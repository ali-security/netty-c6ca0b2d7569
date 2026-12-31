/*
 * Copyright 2026 The Netty Project
 *
 * The Netty Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations
 * under the License.
 */
package io.netty.handler.ssl.ocsp;

import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.codec.http.DefaultFullHttpResponse;
import io.netty.handler.codec.http.FullHttpRequest;
import io.netty.handler.codec.http.FullHttpResponse;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpObjectAggregator;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.codec.http.HttpServerCodec;
import io.netty.handler.codec.http.HttpVersion;
import io.netty.util.NetUtil;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.BasicOCSPRespBuilder;
import org.bouncycastle.cert.ocsp.CertificateStatus;
import org.bouncycastle.cert.ocsp.OCSPReq;
import org.bouncycastle.cert.ocsp.OCSPRespBuilder;
import org.bouncycastle.cert.ocsp.Req;
import org.bouncycastle.cert.ocsp.RespID;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.io.IOException;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.Queue;
import java.util.concurrent.TimeUnit;

/**
 * Builds certificates for tests and serves OCSP responses for them from a local OCSP responder, so the tests never
 * leave the loopback interface.
 */
final class OcspTestUtil {

    private static final SecureRandom RANDOM = new SecureRandom();

    private OcspTestUtil() {
        // Utility
    }

    /**
     * Start a local OCSP responder that answers every request with a {@code GOOD} status, signed with the key of
     * {@code issuer} and including its certificate.
     *
     * @return the {@link Channel} that is bound to a random port
     */
    static Channel startOcspResponder(EventLoopGroup group, final CertAndKey issuer) throws InterruptedException {
        return startOcspResponder(group, issuer, true, null);
    }

    /**
     * Like {@link #startOcspResponder(EventLoopGroup, CertAndKey)}, but the responses are signed with the key of
     * {@code signer}, which does not need to be the issuer of the requested certificate.
     *
     * @param includeSignerCertificate  if the certificate of {@code signer} is included in the responses
     * @param receivedRequests          if not {@code null}, every received {@link OCSPReq} is added to it
     */
    static Channel startOcspResponder(EventLoopGroup group, final CertAndKey signer,
                                      final boolean includeSignerCertificate,
                                      final Queue<OCSPReq> receivedRequests) throws InterruptedException {
        return new ServerBootstrap()
                .group(group)
                .channel(NioServerSocketChannel.class)
                .childHandler(new ChannelInitializer<SocketChannel>() {
                    @Override
                    protected void initChannel(SocketChannel ch) {
                        ch.pipeline().addLast(new HttpServerCodec(), new HttpObjectAggregator(64 * 1024),
                                new LocalOcspResponder(signer, includeSignerCertificate, receivedRequests));
                    }
                })
                .bind(NetUtil.LOCALHOST4, 0)
                .sync().channel();
    }

    /**
     * An Authority Information Access extension that points to the given local OCSP responder.
     */
    static Extension ocspUrlExtension(Channel ocspResponder) throws IOException {
        int port = ((InetSocketAddress) ocspResponder.localAddress()).getPort();
        String url = "http://" + NetUtil.LOCALHOST4.getHostAddress() + ':' + port + '/';
        AuthorityInformationAccess aia = new AuthorityInformationAccess(new AccessDescription(
                AccessDescription.id_ad_ocsp, new GeneralName(GeneralName.uniformResourceIdentifier, url)));
        return new Extension(Extension.authorityInfoAccess, false, new DEROctetString(aia));
    }

    /**
     * Build a certificate with a new RSA key pair.
     *
     * @param subject    the subject of the certificate
     * @param ca         if the certificate is a CA certificate
     * @param issuer     the issuer that signs the certificate, or {@code null} for a self-signed certificate
     * @param extensions additional extensions of the certificate
     */
    static CertAndKey buildCertificate(String subject, boolean ca, CertAndKey issuer, Extension... extensions)
            throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair keyPair = generator.generateKeyPair();

        X500Name subjectName = new X500Name(subject);
        X500Name issuerName = issuer == null ? subjectName :
                X500Name.getInstance(issuer.certificate.getSubjectX500Principal().getEncoded());
        PrivateKey signingKey = issuer == null ? keyPair.getPrivate() : issuer.keyPair.getPrivate();

        long now = System.currentTimeMillis();
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(issuerName,
                new BigInteger(63, RANDOM).add(BigInteger.ONE), new Date(now - TimeUnit.DAYS.toMillis(1)),
                new Date(now + TimeUnit.DAYS.toMillis(1)), subjectName, keyPair.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        if (ca) {
            builder.addExtension(Extension.keyUsage, true,
                    new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign | KeyUsage.digitalSignature));
        }
        for (Extension extension : extensions) {
            builder.addExtension(extension);
        }
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(signingKey);
        X509Certificate certificate = new JcaX509CertificateConverter().getCertificate(builder.build(signer));
        return new CertAndKey(certificate, keyPair);
    }

    static final class CertAndKey {
        final X509Certificate certificate;
        final KeyPair keyPair;

        CertAndKey(X509Certificate certificate, KeyPair keyPair) {
            this.certificate = certificate;
            this.keyPair = keyPair;
        }
    }

    private static final class LocalOcspResponder extends SimpleChannelInboundHandler<FullHttpRequest> {
        private final CertAndKey issuer;
        private final boolean includeSignerCertificate;
        private final Queue<OCSPReq> receivedRequests;

        LocalOcspResponder(CertAndKey issuer, boolean includeSignerCertificate, Queue<OCSPReq> receivedRequests) {
            this.issuer = issuer;
            this.includeSignerCertificate = includeSignerCertificate;
            this.receivedRequests = receivedRequests;
        }

        @Override
        protected void channelRead0(ChannelHandlerContext ctx, FullHttpRequest request) throws Exception {
            byte[] requestBytes = new byte[request.content().readableBytes()];
            request.content().readBytes(requestBytes);
            OCSPReq ocspReq = new OCSPReq(requestBytes);
            if (receivedRequests != null) {
                receivedRequests.add(ocspReq);
            }

            X509CertificateHolder issuerHolder = new JcaX509CertificateHolder(issuer.certificate);
            BasicOCSPRespBuilder respBuilder = new BasicOCSPRespBuilder(new RespID(issuerHolder.getSubject()));
            Extension nonce = ocspReq.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce);
            if (nonce != null) {
                respBuilder.setResponseExtensions(new Extensions(nonce));
            }
            long now = System.currentTimeMillis();
            // Answer for whatever was asked, like a responder an attacker controls would.
            for (Req req : ocspReq.getRequestList()) {
                respBuilder.addResponse(req.getCertID(), CertificateStatus.GOOD,
                        new Date(now - TimeUnit.MINUTES.toMillis(1)), new Date(now + TimeUnit.HOURS.toMillis(1)),
                        (Extensions) null);
            }
            ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                    .build(issuer.keyPair.getPrivate());
            BasicOCSPResp basicResp = respBuilder.build(signer,
                    includeSignerCertificate ? new X509CertificateHolder[] { issuerHolder } : null, new Date(now));
            byte[] encoded = new OCSPRespBuilder().build(OCSPRespBuilder.SUCCESSFUL, basicResp).getEncoded();

            FullHttpResponse response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1, HttpResponseStatus.OK,
                    Unpooled.wrappedBuffer(encoded));
            response.headers()
                    .set(HttpHeaderNames.CONTENT_TYPE, "application/ocsp-response")
                    .set(HttpHeaderNames.CONTENT_LENGTH, response.content().readableBytes());
            ctx.writeAndFlush(response).addListener(ChannelFutureListener.CLOSE);
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            ctx.close();
        }
    }
}
