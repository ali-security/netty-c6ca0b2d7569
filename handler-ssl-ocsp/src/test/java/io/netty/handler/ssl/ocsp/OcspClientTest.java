/*
 * Copyright 2022 The Netty Project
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
import io.netty.channel.ChannelFactory;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.ChannelOutboundHandlerAdapter;
import io.netty.channel.ChannelPromise;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.ReflectiveChannelFactory;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.DatagramChannel;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioDatagramChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.channel.socket.nio.NioSocketChannel;
import io.netty.handler.codec.http.DefaultFullHttpResponse;
import io.netty.handler.codec.http.FullHttpRequest;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpObjectAggregator;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.codec.http.HttpServerCodec;
import io.netty.handler.codec.http.HttpVersion;
import io.netty.handler.ssl.ocsp.OcspServerCertificateValidatorTest.TestPki;
import io.netty.handler.ssl.ocsp.OcspTestUtil.CertAndKey;
import io.netty.resolver.dns.DnsNameResolver;
import io.netty.util.NetUtil;
import io.netty.util.concurrent.Promise;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.ocsp.OCSPResponse;
import org.bouncycastle.asn1.ocsp.OCSPResponseStatus;
import org.bouncycastle.asn1.ocsp.ResponseBytes;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.BasicOCSPRespBuilder;
import org.bouncycastle.cert.ocsp.CertificateID;
import org.bouncycastle.cert.ocsp.CertificateStatus;
import org.bouncycastle.cert.ocsp.OCSPException;
import org.bouncycastle.cert.ocsp.OCSPResp;
import org.bouncycastle.cert.ocsp.OCSPRespBuilder;
import org.bouncycastle.cert.ocsp.RespID;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.net.ssl.HttpsURLConnection;
import java.io.IOException;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.net.URL;
import java.nio.channels.ClosedChannelException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

import static io.netty.handler.ssl.ocsp.OcspServerCertificateValidator.createDefaultResolver;
import static io.netty.handler.ssl.ocsp.OcspTestUtil.buildCertificate;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OcspClientTest {

    private static final String OCSP_URL = "http://127.0.0.1:8080/";

    @Test
    void simpleOcspQueryTest() throws IOException, ExecutionException, InterruptedException {
        HttpsURLConnection httpsConnection = null;
        try {
            URL url = new URL("https://www.digicert.com");
            httpsConnection = (HttpsURLConnection) url.openConnection();
            httpsConnection.connect();

            // Pull server certificates for validation
            X509Certificate[] certs = (X509Certificate[]) httpsConnection.getServerCertificates();
            X509Certificate serverCert = certs[0];
            X509Certificate certIssuer = certs[1];

            Promise<BasicOCSPResp> promise = IoTransport.DEFAULT.eventLoop().newPromise();
            OcspClient.query(serverCert, certIssuer, false,
                    IoTransport.DEFAULT, createDefaultResolver(IoTransport.DEFAULT), promise);
            BasicOCSPResp basicOCSPResp = promise.get();

            // 'null' means certificate is valid
            assertNull(basicOCSPResp.getResponses()[0].getCertStatus());
        } finally {
            if (httpsConnection != null) {
                httpsConnection.disconnect();
            }
        }
    }

    /**
     * Reproduces the OCSP response replay described by CVE-2026-56820: a {@code GOOD} response that was
     * legitimately issued (and signed) by the same CA, but for a completely unrelated certificate, must not
     * be accepted for the certificate that was actually queried. The same is true for a response whose CertID
     * carries the right serial number but names a different issuing CA. The other two scenarios make sure a
     * response that is not a {@link BasicOCSPResp} at all is rejected instead of being blindly cast.
     */
    @ParameterizedTest
    @ValueSource(strings = {"unrelated-certificate", "foreign-issuer", "non-basic-response-type",
            "null-response-bytes"})
    void testCertIdBypass(String scenario) throws Exception {
        TestPki pki = new TestPki(OCSP_URL);

        Promise<BasicOCSPResp> promise = queryWithResponse(pki, forgedResponse(scenario, pki));

        assertFalse(promise.isSuccess(), "OCSP response for an unrelated certificate must not be accepted");
        if ("unrelated-certificate".equals(scenario) || "foreign-issuer".equals(scenario)) {
            assertInstanceOf(CertificateException.class, promise.cause());
        } else {
            assertInstanceOf(OCSPException.class, promise.cause());
        }
    }

    /**
     * A response that was issued for the queried certificate must still be accepted.
     */
    @Test
    void testMatchingCertIdAccepted() throws Exception {
        TestPki pki = new TestPki(OCSP_URL);

        Promise<BasicOCSPResp> promise = queryWithResponse(pki, pki.ocspResponse(false));

        assertTrue(promise.isSuccess(), String.valueOf(promise.cause()));
        assertEquals(pki.serverCert.getSerialNumber(),
                promise.getNow().getResponses()[0].getCertID().getSerialNumber());
    }

    /**
     * A closed connection must fail the pending OCSP promise instead of leaving the caller waiting forever.
     */
    @Test
    void channelInactiveFailsPendingResponsePromise() {
        EmbeddedChannel channel = new EmbeddedChannel();
        Promise<OCSPResp> promise = channel.eventLoop().newPromise();
        channel.pipeline().addLast(new OcspHttpHandler(promise, 10000));

        channel.finishAndReleaseAll();

        assertFalse(promise.isSuccess());
        assertInstanceOf(ClosedChannelException.class, promise.cause());
    }

    /**
     * Once the promise handed to the query is completed (for example because the caller timed out), the connection
     * to the responder must be closed instead of being kept around until the HTTP exchange times out on its own.
     */
    @Test
    void completingThePromiseClosesTheConnectionToTheResponder() throws Exception {
        final CountDownLatch requestReceived = new CountDownLatch(1);
        final CountDownLatch connectionClosed = new CountDownLatch(1);
        EventLoopGroup serverGroup = new NioEventLoopGroup(1);
        try {
            // A responder that accepts the request but never answers it.
            Channel server = new ServerBootstrap()
                    .group(serverGroup)
                    .channel(NioServerSocketChannel.class)
                    .childHandler(new ChannelInitializer<SocketChannel>() {
                        @Override
                        protected void initChannel(SocketChannel ch) {
                            ch.pipeline().addLast(new HttpServerCodec(), new HttpObjectAggregator(64 * 1024),
                                    new SimpleChannelInboundHandler<FullHttpRequest>() {
                                        @Override
                                        protected void channelRead0(ChannelHandlerContext ctx, FullHttpRequest msg) {
                                            requestReceived.countDown();
                                        }

                                        @Override
                                        public void channelInactive(ChannelHandlerContext ctx) throws Exception {
                                            connectionClosed.countDown();
                                            super.channelInactive(ctx);
                                        }
                                    });
                        }
                    })
                    .bind(NetUtil.LOCALHOST4, 0)
                    .sync().channel();
            try {
                int port = ((InetSocketAddress) server.localAddress()).getPort();
                TestPki pki = new TestPki("http://" + NetUtil.LOCALHOST4.getHostAddress() + ':' + port + '/');

                DnsNameResolver resolver = createDefaultResolver(IoTransport.DEFAULT);
                try {
                    Promise<BasicOCSPResp> promise = IoTransport.DEFAULT.eventLoop().newPromise();
                    OcspClient.query(pki.serverCert, pki.issuerCert, true,
                            IoTransport.DEFAULT, resolver, promise);
                    assertTrue(requestReceived.await(10, TimeUnit.SECONDS), "The responder was not queried");

                    // Give up, like OcspServerCertificateValidator does when the query takes too long.
                    assertTrue(promise.tryFailure(new OCSPException("gave up")));

                    // The HTTP exchange has its own timeout of 10 seconds, so the connection being closed well
                    // before that is the effect of the promise completing.
                    assertTrue(connectionClosed.await(5, TimeUnit.SECONDS),
                            "The connection to the responder must be closed when the promise is completed");
                } finally {
                    resolver.close();
                }
            } finally {
                server.close().sync();
            }
        } finally {
            serverGroup.shutdownGracefully(0, 1, TimeUnit.SECONDS).syncUninterruptibly();
        }
    }

    @Test
    void findIssuerReturnsTrustAnchorThatIssuedLeaf() throws Exception {
        CertAndKey root = buildCertificate("CN=TrustedRootCA", true, null);
        CertAndKey leaf = buildCertificate("CN=Leaf", false, root);

        assertEquals(root.certificate, OcspClient.findIssuer(
                new Certificate[] { leaf.certificate, root.certificate }, anchors(root)));
        assertEquals(root.certificate, OcspClient.findIssuer(
                new Certificate[] { leaf.certificate }, anchors(root)));
    }

    @Test
    void findIssuerReturnsIntermediateThatIssuedLeaf() throws Exception {
        CertAndKey root = buildCertificate("CN=TrustedRootCA", true, null);
        CertAndKey intermediate = buildCertificate("CN=IntermediateCA", true, root);
        CertAndKey leaf = buildCertificate("CN=Leaf", false, intermediate);

        assertEquals(intermediate.certificate, OcspClient.findIssuer(
                new Certificate[] { leaf.certificate, intermediate.certificate }, anchors(root)));
    }

    @Test
    void findIssuerRejectsIntermediateThatWasNotSent() throws Exception {
        CertAndKey root = buildCertificate("CN=TrustedRootCA", true, null);
        CertAndKey intermediate = buildCertificate("CN=IntermediateCA", true, root);
        final CertAndKey leaf = buildCertificate("CN=Leaf", false, intermediate);
        final X509Certificate[] anchors = anchors(root);

        assertThrows(CertificateException.class, new Executable() {
            @Override
            public void execute() throws Throwable {
                OcspClient.findIssuer(new Certificate[] { leaf.certificate }, anchors);
            }
        });
    }

    @Test
    void findIssuerIgnoresUnrelatedCertificateAtPositionOne() throws Exception {
        CertAndKey root = buildCertificate("CN=TrustedRootCA", true, null);
        CertAndKey leaf = buildCertificate("CN=Leaf", false, root);
        CertAndKey forged = buildCertificate("CN=ForgedCA", true, null);

        assertEquals(root.certificate, OcspClient.findIssuer(
                new Certificate[] { leaf.certificate, forged.certificate }, anchors(root)));
    }

    @Test
    void findIssuerIgnoresCertificateWithSameNameButDifferentKey() throws Exception {
        CertAndKey root = buildCertificate("CN=TrustedRootCA", true, null);
        CertAndKey leaf = buildCertificate("CN=Leaf", false, root);
        // Same subject as the real issuer, but not the key that signed the leaf.
        CertAndKey impostor = buildCertificate("CN=TrustedRootCA", true, null);

        assertEquals(root.certificate, OcspClient.findIssuer(
                new Certificate[] { leaf.certificate, impostor.certificate }, anchors(root)));
    }

    @Test
    void findIssuerRejectsIssuerThatIsNotTrusted() throws Exception {
        CertAndKey root = buildCertificate("CN=TrustedRootCA", true, null);
        final CertAndKey leaf = buildCertificate("CN=Leaf", false, root);
        final X509Certificate[] anchors = anchors(buildCertificate("CN=OtherRootCA", true, null));
        final X509Certificate rootCertificate = root.certificate;

        // The chain contains the real issuer, but it is not what the trust manager trusts.
        assertThrows(CertificateException.class, new Executable() {
            @Override
            public void execute() throws Throwable {
                OcspClient.findIssuer(new Certificate[] { leaf.certificate, rootCertificate }, anchors);
            }
        });
    }

    @Test
    void findIssuerRejectsMissingTrustAnchors() throws Exception {
        CertAndKey root = buildCertificate("CN=TrustedRootCA", true, null);
        final CertAndKey leaf = buildCertificate("CN=Leaf", false, root);
        final X509Certificate rootCertificate = root.certificate;

        assertThrows(CertificateException.class, new Executable() {
            @Override
            public void execute() throws Throwable {
                OcspClient.findIssuer(new Certificate[] { leaf.certificate, rootCertificate },
                        new X509Certificate[0]);
            }
        });
    }

    @Test
    void findIssuerRejectsTrustAnchorAsEndEntityCertificate() throws Exception {
        final CertAndKey root = buildCertificate("CN=TrustedRootCA", true, null);
        final X509Certificate[] anchors = anchors(root);

        assertThrows(CertificateException.class, new Executable() {
            @Override
            public void execute() throws Throwable {
                OcspClient.findIssuer(new Certificate[] { root.certificate }, anchors);
            }
        });
    }

    private static X509Certificate[] anchors(CertAndKey... roots) {
        X509Certificate[] anchors = new X509Certificate[roots.length];
        for (int i = 0; i < roots.length; i++) {
            anchors[i] = roots[i].certificate;
        }
        return anchors;
    }

    /**
     * Runs {@link OcspClient#query} against an OCSP "responder" that answers with the given encoded response.
     * The connection to the responder is faked: the connect is intercepted and the response is injected
     * directly into the pipeline.
     */
    private static Promise<BasicOCSPResp> queryWithResponse(TestPki pki, final byte[] ocspResponse)
            throws Exception {
        EventLoopGroup group = new NioEventLoopGroup(1);
        try {
            IoTransport transport = IoTransport.create(group.next(), new ChannelFactory<SocketChannel>() {
                @Override
                public SocketChannel newChannel() {
                    NioSocketChannel channel = new NioSocketChannel();
                    channel.pipeline().addFirst(new ChannelOutboundHandlerAdapter() {
                        @Override
                        public void connect(final ChannelHandlerContext ctx, SocketAddress remoteAddress,
                                            SocketAddress localAddress, ChannelPromise promise) {
                            promise.setSuccess();

                            ctx.executor().execute(new Runnable() {
                                @Override
                                public void run() {
                                    ctx.pipeline().fireChannelActive();
                                    DefaultFullHttpResponse httpResponse = new DefaultFullHttpResponse(
                                            HttpVersion.HTTP_1_1, HttpResponseStatus.OK,
                                            Unpooled.wrappedBuffer(ocspResponse));
                                    httpResponse.headers().set(HttpHeaderNames.CONTENT_TYPE,
                                            "application/ocsp-response");
                                    httpResponse.headers().set(HttpHeaderNames.CONTENT_LENGTH,
                                            httpResponse.content().readableBytes());

                                    ctx.pipeline().fireChannelRead(httpResponse);
                                }
                            });
                        }
                    });
                    return channel;
                }
            }, new ReflectiveChannelFactory<DatagramChannel>(NioDatagramChannel.class));

            DnsNameResolver resolver = createDefaultResolver(transport);
            try {
                Promise<BasicOCSPResp> promise = transport.eventLoop().newPromise();
                OcspClient.query(pki.serverCert, pki.issuerCert, false, transport, resolver, promise);
                assertTrue(promise.await(10, TimeUnit.SECONDS), "OCSP query did not complete");
                return promise;
            } finally {
                resolver.close();
            }
        } finally {
            group.shutdownGracefully(0, 1, TimeUnit.SECONDS).syncUninterruptibly();
        }
    }

    private static byte[] forgedResponse(String scenario, TestPki pki) throws Exception {
        if ("non-basic-response-type".equals(scenario)) {
            ResponseBytes responseBytes = new ResponseBytes(
                    new ASN1ObjectIdentifier("1.2.3.4.5"),
                    new DEROctetString(new byte[]{ 0x30, 0x00 }));
            return new OCSPResponse(new OCSPResponseStatus(OCSPResponseStatus.SUCCESSFUL), responseBytes)
                    .getEncoded();
        }
        if ("null-response-bytes".equals(scenario)) {
            return new OCSPResponse(new OCSPResponseStatus(OCSPResponseStatus.UNAUTHORIZED), null).getEncoded();
        }
        if ("unrelated-certificate".equals(scenario)) {
            // A GOOD response legitimately signed by the CA, but for another certificate it issued.
            return goodResponse(pki, pki.issuerCert, pki.serverCert.getSerialNumber().add(BigInteger.ONE));
        }
        if ("foreign-issuer".equals(scenario)) {
            // A GOOD response signed by the CA for the queried serial number, but naming another issuer.
            X509Certificate foreignIssuer = new TestPki(OCSP_URL).issuerCert;
            return goodResponse(pki, foreignIssuer, pki.serverCert.getSerialNumber());
        }
        throw new IllegalArgumentException(scenario);
    }

    /**
     * Build a {@code GOOD} OCSP response, signed by the issuer of the given {@link TestPki}, whose CertID is
     * computed from the given issuer certificate and serial number.
     */
    private static byte[] goodResponse(TestPki pki, X509Certificate certIdIssuer, BigInteger certIdSerial)
            throws Exception {
        CertificateID certificateId = new CertificateID(
                new JcaDigestCalculatorProviderBuilder().build().get(CertificateID.HASH_SHA1),
                new JcaX509CertificateHolder(certIdIssuer), certIdSerial);

        JcaX509CertificateHolder responderHolder = new JcaX509CertificateHolder(pki.issuerCert);
        long now = System.currentTimeMillis();
        BasicOCSPRespBuilder builder = new BasicOCSPRespBuilder(new RespID(responderHolder.getSubject()));
        builder.addResponse(certificateId, CertificateStatus.GOOD, new Date(now - TimeUnit.MINUTES.toMillis(1)),
                new Date(now + TimeUnit.HOURS.toMillis(1)), (Extensions) null);
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(pki.issuerKeyPair.getPrivate());
        BasicOCSPResp basicResponse = builder.build(signer, new X509CertificateHolder[] { responderHolder },
                new Date(now));
        return new OCSPRespBuilder().build(OCSPRespBuilder.SUCCESSFUL, basicResponse).getEncoded();
    }
}
