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

import io.netty.bootstrap.Bootstrap;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import io.netty.channel.ChannelDuplexHandler;
import io.netty.channel.ChannelFuture;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandler;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.ChannelOption;
import io.netty.channel.ChannelPipeline;
import io.netty.channel.ChannelPromise;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.ReflectiveChannelFactory;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.DatagramChannel;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioDatagramChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.channel.socket.nio.NioSocketChannel;
import io.netty.handler.codec.http.DefaultFullHttpResponse;
import io.netty.handler.codec.http.FullHttpRequest;
import io.netty.handler.codec.http.FullHttpResponse;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpObjectAggregator;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.codec.http.HttpServerCodec;
import io.netty.handler.codec.http.HttpVersion;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.SslHandshakeCompletionEvent;
import io.netty.handler.ssl.SslProvider;
import io.netty.handler.ssl.ocsp.OcspTestUtil.CertAndKey;
import io.netty.resolver.dns.DnsNameResolver;
import io.netty.util.CharsetUtil;
import io.netty.util.NetUtil;
import io.netty.util.ReferenceCountUtil;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers;
import org.bouncycastle.asn1.ocsp.OCSPResponse;
import org.bouncycastle.asn1.ocsp.OCSPResponseStatus;
import org.bouncycastle.asn1.ocsp.ResponseBytes;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.BasicOCSPRespBuilder;
import org.bouncycastle.cert.ocsp.CertificateID;
import org.bouncycastle.cert.ocsp.CertificateStatus;
import org.bouncycastle.cert.ocsp.OCSPException;
import org.bouncycastle.cert.ocsp.OCSPReq;
import org.bouncycastle.cert.ocsp.OCSPResp;
import org.bouncycastle.cert.ocsp.OCSPRespBuilder;
import org.bouncycastle.cert.ocsp.RespID;
import org.bouncycastle.cert.ocsp.RevokedStatus;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.function.Executable;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedKeyManager;
import javax.net.ssl.X509TrustManager;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static io.netty.handler.ssl.ocsp.OcspServerCertificateValidator.createDefaultResolver;
import static io.netty.handler.ssl.ocsp.OcspTestUtil.buildCertificate;
import static io.netty.handler.ssl.ocsp.OcspTestUtil.ocspUrlExtension;
import static io.netty.handler.ssl.ocsp.OcspTestUtil.startOcspResponder;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OcspServerCertificateValidatorTest {

    @Test
    void defaultResolverUsesSecondFactorDefences() {
        DnsNameResolver resolver = OcspServerCertificateValidator.createDefaultResolver(IoTransport.DEFAULT);
        try {
            assertTrue(resolver.isCaseRandomizationEnabled());
            assertTrue(resolver.isDnsCookiesEnabled());
        } finally {
            resolver.close();
        }
    }

    private static final String CLIENT_SECRET = "SECRET_DATA";
    private static final String SERVER_DATA = "SERVER_DATA";
    private static final String HANDSHAKE = "HANDSHAKE";
    private static final String READ = "READ";
    private static final String EXCEPTION = "EXCEPTION";
    private static final String LATE_DATA = "LATE_DATA";
    private static final long OCSP_RESPONDER_DELAY_MILLIS = 500;
    // Same as the default of OcspServerCertificateValidator.
    private static final long DEFAULT_QUERY_TIMEOUT_MILLIS = 10000;

    /**
     * Well within the 15 minutes of clock skew that the validator tolerates by default.
     */
    private static final long FRESH_THIS_UPDATE_AGE_MILLIS = TimeUnit.MINUTES.toMillis(1);

    /**
     * Far outside the 15 minutes of clock skew that the validator tolerates by default.
     */
    private static final long STALE_THIS_UPDATE_AGE_MILLIS = TimeUnit.HOURS.toMillis(2);

    /**
     * A response age that is unremarkable for a real CA, but far outside the clock skew tolerance.
     */
    private static final long OLD_THIS_UPDATE_AGE_MILLIS = TimeUnit.DAYS.toMillis(7);

    private static final long NEXT_UPDATE_AHEAD_MILLIS = TimeUnit.HOURS.toMillis(1);

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void connectUsingHttpAndValidateCertificateUsingOcspTest() throws Exception {
        Outcome outcome = validateCertificate(false, false, true);

        assertNull(outcome.failure.get());
        assertEquals(OcspResponse.Status.VALID, outcome.status.get());
        assertEquals(1, outcome.ocspRequests.size());
        // The OCSP responder must have been asked about the certificate of the real issuer.
        assertTrue(outcome.ocspRequests.peek().getRequestList()[0].getCertID().matchesIssuer(
                new JcaX509CertificateHolder(outcome.issuer.certificate),
                new JcaDigestCalculatorProviderBuilder().build()));
    }

    /**
     * The issuer is looked up using the {@link X509TrustManager} that is passed to the validator. The default trust
     * manager of the JVM does not trust the private CA of the test, so the validation must fail closed instead of
     * falling back to the certificate the peer sent at position 1 of its chain.
     */
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void issuerIsNotFoundWithDefaultTrustManagerFailsClosed() throws Exception {
        Outcome outcome = validateCertificate(false, false, false);

        assertNotEquals(OcspResponse.Status.VALID, outcome.status.get());
        assertInstanceOf(CertificateException.class, outcome.failure.get());
        assertEquals(0, outcome.ocspRequests.size(), "OCSP responder must not be queried without a trusted issuer");
        assertTrue(outcome.channelClosed, "Channel was not closed");
    }

    /**
     * The OCSP response must be verified against the certificate that issued the server certificate and not against
     * whatever the peer put at position 1 of its chain, otherwise the response can be forged by the peer.
     * <p>
     * The responder answers for the CertID it was asked about and signs with the key of the forged issuer the peer
     * sent, which is what an attacker would do. If the forged issuer were used as the issuer, this would be VALID.
     */
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void responseSignedByForgedIssuerSentByPeerIsRejected() throws Exception {
        Outcome outcome = validateCertificate(true, false, true);

        assertNotEquals(OcspResponse.Status.VALID, outcome.status.get());
        assertEquals(1, outcome.ocspRequests.size(), "OCSP responder must be queried with the real issuer");
        assertTrue(outcome.ocspRequests.peek().getRequestList()[0].getCertID().matchesIssuer(
                new JcaX509CertificateHolder(outcome.issuer.certificate),
                new JcaDigestCalculatorProviderBuilder().build()));
        assertInstanceOf(OCSPException.class, outcome.failure.get());
        assertTrue(outcome.channelClosed, "Channel was not closed for a forged OCSP response");
    }

    /**
     * Like {@link #responseSignedByForgedIssuerSentByPeerIsRejected()}, but the response also includes the forged
     * issuer certificate, which is marked for OCSP signing. If the forged issuer were used as the issuer, it would be
     * seen as the issuing CA itself, and otherwise it must not be accepted as a delegated responder either, as the
     * real issuer did not issue it.
     */
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void responseSignedByForgedIssuerIncludedInResponseIsRejected() throws Exception {
        Outcome outcome = validateCertificate(true, true, true);

        assertNotEquals(OcspResponse.Status.VALID, outcome.status.get());
        assertEquals(1, outcome.ocspRequests.size(), "OCSP responder must be queried with the real issuer");
        assertTrue(outcome.ocspRequests.peek().getRequestList()[0].getCertID().matchesIssuer(
                new JcaX509CertificateHolder(outcome.issuer.certificate),
                new JcaDigestCalculatorProviderBuilder().build()));
        assertInstanceOf(OCSPException.class, outcome.failure.get());
        assertTrue(outcome.channelClosed, "Channel was not closed for a forged OCSP response");
    }

    private static final class Outcome {
        CertAndKey issuer;
        final AtomicReference<OcspResponse.Status> status = new AtomicReference<OcspResponse.Status>();
        final AtomicReference<Throwable> failure = new AtomicReference<Throwable>();
        final Queue<OCSPReq> ocspRequests = new ConcurrentLinkedQueue<OCSPReq>();
        volatile boolean channelClosed;
    }

    /**
     * Performs a TLS handshake against a local server whose certificate status is served by a local OCSP responder,
     * using {@link OcspServerCertificateValidator} with {@code closeAndThrowIfNotValid} enabled.
     *
     * @param forgedIssuerOnWire         the server sends a self-signed certificate, that did not issue its
     *                                   certificate, in place of the real issuer, and the OCSP responses are signed
     *                                   with the key of that certificate, like an attacker would.
     * @param includeSignerCertificate   the OCSP responses include the certificate of the signer
     * @param passTrustManager           pass the {@link X509TrustManager} that trusts the real issuer to the
     *                                   validator instead of using the default trust manager of the JVM
     */
    private static Outcome validateCertificate(boolean forgedIssuerOnWire, boolean includeSignerCertificate,
                                               boolean passTrustManager) throws Exception {
        final Outcome outcome = new Outcome();
        final CountDownLatch latch = new CountDownLatch(1);
        EventLoopGroup eventLoopGroup = new NioEventLoopGroup();
        SslContext serverSslContext = null;
        SslContext clientSslContext = null;
        Channel ocspResponder = null;
        Channel tlsServer = null;
        Channel client = null;

        try {
            CertAndKey caRoot = buildCertificate("CN=TrustedRootCA", true, null);
            outcome.issuer = caRoot;

            // An attacker controlled self-signed certificate that is sent in place of the real issuer. It must not
            // have the subject of the real issuer: the JDK trust manager would then treat [leaf, forged] as a
            // correctly ordered chain issued by a trusted subject, validate it as sent and fail the handshake. With
            // a different subject it builds its own path to the real issuer, so the handshake succeeds and OCSP is
            // reached.
            CertAndKey forgedIssuer = null;
            if (forgedIssuerOnWire) {
                forgedIssuer = buildCertificate("CN=ForgedOcspIssuerCA", true, null,
                        new Extension(Extension.extendedKeyUsage, false,
                                new DEROctetString(new ExtendedKeyUsage(KeyPurposeId.id_kp_OCSPSigning))));
            }

            // Start a local OCSP responder so the test never leaves the loopback interface. In forged mode the
            // responses are signed with the key of the forged issuer.
            ocspResponder = startOcspResponder(eventLoopGroup, forgedIssuer != null ? forgedIssuer : caRoot,
                    includeSignerCertificate, outcome.ocspRequests);
            CertAndKey serverCert = buildCertificate("CN=localhost", false, caRoot, ocspUrlExtension(ocspResponder));

            if (forgedIssuer != null) {
                serverSslContext = SslContextBuilder.forServer(new FixedChainKeyManager(
                        serverCert.keyPair.getPrivate(), serverCert.certificate, forgedIssuer.certificate))
                        .sslProvider(SslProvider.JDK)
                        .build();
            } else {
                serverSslContext = SslContextBuilder.forServer(serverCert.keyPair.getPrivate(),
                        serverCert.certificate, caRoot.certificate)
                        .sslProvider(SslProvider.JDK)
                        .build();
            }
            final SslContext serverSslCtx = serverSslContext;
            tlsServer = new ServerBootstrap()
                    .group(eventLoopGroup)
                    .channel(NioServerSocketChannel.class)
                    .childHandler(new ChannelInitializer<SocketChannel>() {
                        @Override
                        protected void initChannel(SocketChannel ch) {
                            ch.pipeline().addLast(serverSslCtx.newHandler(ch.alloc()));
                        }
                    })
                    .bind(NetUtil.LOCALHOST4, 0)
                    .sync().channel();
            final int tlsPort = ((InetSocketAddress) tlsServer.localAddress()).getPort();

            // Trust the real issuer. A forged issuer with a different subject in the chain sent by the server is not
            // part of the trusted path, so the handshake succeeds even if the server sends it.
            TrustManagerFactory trustManagerFactory = trustManagerFactory(caRoot.certificate);
            final X509TrustManager trustManager = (X509TrustManager) trustManagerFactory.getTrustManagers()[0];
            clientSslContext = SslContextBuilder.forClient()
                    .trustManager(trustManagerFactory)
                    .sslProvider(SslProvider.JDK)
                    .build();
            final SslContext clientSslCtx = clientSslContext;
            final boolean passTrustManagerToValidator = passTrustManager;

            client = new Bootstrap()
                    .group(eventLoopGroup)
                    .channel(NioSocketChannel.class)
                    .option(ChannelOption.TCP_NODELAY, true)
                    .handler(new ChannelInitializer<SocketChannel>() {
                        @Override
                        protected void initChannel(SocketChannel ch) {
                            ch.pipeline().addLast(clientSslCtx.newHandler(ch.alloc(), "localhost", tlsPort));
                            ch.pipeline().addLast(passTrustManagerToValidator ?
                                    new OcspServerCertificateValidator(false, IoTransport.DEFAULT, trustManager) :
                                    new OcspServerCertificateValidator(false));
                            ch.pipeline().addLast(new ChannelInboundHandlerAdapter() {
                                @Override
                                public void userEventTriggered(ChannelHandlerContext ctx, Object evt) {
                                    if (evt instanceof OcspValidationEvent) {
                                        OcspValidationEvent event = (OcspValidationEvent) evt;

                                        outcome.status.set(event.response().status());
                                        latch.countDown();
                                    }
                                }

                                @Override
                                public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
                                    outcome.failure.compareAndSet(null, cause);
                                    latch.countDown();
                                }
                            });
                        }
                    })
                    .connect(NetUtil.LOCALHOST4, tlsPort)
                    .sync().channel();

            // Wait for maximum of 1 minute for Ocsp validation to happen
            assertTrue(latch.await(1, TimeUnit.MINUTES));

            // A VALID response leaves the channel open, close it ourselves in that case.
            if (outcome.status.get() == OcspResponse.Status.VALID) {
                client.close();
            }
            // Wait for Channel to be closed
            assertTrue(client.closeFuture().await(10, TimeUnit.SECONDS), "Channel was not closed");
            outcome.channelClosed = true;
            return outcome;
        } finally {
            if (client != null) {
                client.close().syncUninterruptibly();
            }
            if (tlsServer != null) {
                tlsServer.close().syncUninterruptibly();
            }
            if (ocspResponder != null) {
                ocspResponder.close().syncUninterruptibly();
            }
            ReferenceCountUtil.release(serverSslContext);
            ReferenceCountUtil.release(clientSslContext);
            eventLoopGroup.shutdownGracefully(0, 1, TimeUnit.SECONDS).syncUninterruptibly();
        }
    }

    /**
     * A {@link TrustManagerFactory} that trusts the given certificate, like the one a client would use to validate
     * the chain sent by the server.
     */
    private static TrustManagerFactory trustManagerFactory(X509Certificate trusted) throws Exception {
        KeyStore trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
        trustStore.load(null, null);
        trustStore.setCertificateEntry("root", trusted);
        TrustManagerFactory trustManagerFactory =
                TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trustManagerFactory.init(trustStore);
        return trustManagerFactory;
    }

    /**
     * Serves a single key and certificate chain exactly as given, without the chain validation a
     * {@link java.security.KeyStore} performs, so a server can send a chain an attacker would send.
     */
    private static final class FixedChainKeyManager extends X509ExtendedKeyManager {
        private static final String ALIAS = "server";

        private final PrivateKey key;
        private final X509Certificate[] chain;
        private final String keyAlgorithm;

        FixedChainKeyManager(PrivateKey key, X509Certificate... chain) {
            this.key = key;
            this.chain = chain.clone();
            keyAlgorithm = key.getAlgorithm();
        }

        private boolean matches(String keyType) {
            // Key types are for example "EC", "EC_EC" or "RSA", see OpenSslKeyMaterialManager.
            return keyType != null && (keyType.equals(keyAlgorithm) || keyType.startsWith(keyAlgorithm + '_'));
        }

        @Override
        public String[] getClientAliases(String keyType, Principal[] issuers) {
            return null;
        }

        @Override
        public String chooseClientAlias(String[] keyTypes, Principal[] issuers, Socket socket) {
            return null;
        }

        @Override
        public String[] getServerAliases(String keyType, Principal[] issuers) {
            return matches(keyType) ? new String[] { ALIAS } : null;
        }

        @Override
        public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
            return matches(keyType) ? ALIAS : null;
        }

        @Override
        public String chooseEngineServerAlias(String keyType, Principal[] issuers, SSLEngine engine) {
            return matches(keyType) ? ALIAS : null;
        }

        @Override
        public X509Certificate[] getCertificateChain(String alias) {
            return ALIAS.equals(alias) ? chain.clone() : null;
        }

        @Override
        public PrivateKey getPrivateKey(String alias) {
            return ALIAS.equals(alias) ? key : null;
        }
    }

    /**
     * A server presenting a revoked certificate must not be able to exchange application data with the client
     * while the (deliberately slow) OCSP check is still in flight: the client must not send its data to the
     * server, the data the server pushes must not reach the client's handlers, and the client's handlers must
     * not see the handshake completion before the OCSP verdict.
     */
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void noApplicationDataIsExchangedBeforeRevokedCertificateIsDetected() throws Exception {
        TlsExchange exchange = runTlsExchange(ResponderBehaviour.REVOKED);

        assertTrue(exchange.serverHandshakeDone, "TLS handshake must have completed on the server");
        assertEquals(1, exchange.ocspRequests.get(), "OCSP responder must be queried");
        assertTrue(exchange.clientClosed, "Channel must be closed for a REVOKED certificate");
        assertTrue(exchange.events.contains("OCSP:" + OcspResponse.Status.REVOKED),
                "OCSP verdict must be delivered: " + exchange.events);
        assertFalse(exchange.serverReceived.toString().contains(CLIENT_SECRET),
                "Client data was sent to a server with a revoked certificate: " + exchange.events);
        assertFalse(exchange.clientReceived.toString().contains(SERVER_DATA),
                "Data from a server with a revoked certificate was processed: " + exchange.events);
        assertFalse(exchange.events.contains(READ), "Unexpected inbound data: " + exchange.events);
        assertHandshakeNotBefore("OCSP:" + OcspResponse.Status.REVOKED, exchange.events);
    }

    /**
     * When the OCSP query fails (here the responder hangs up without an answer) the certificate was never
     * validated, so the connection must be closed instead of being handed to the application.
     */
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void noApplicationDataIsExchangedWhenOcspQueryFails() throws Exception {
        TlsExchange exchange = runTlsExchange(ResponderBehaviour.CLOSE_WITHOUT_RESPONSE);

        assertTrue(exchange.serverHandshakeDone, "TLS handshake must have completed on the server");
        assertEquals(1, exchange.ocspRequests.get(), "OCSP responder must be queried");
        assertTrue(exchange.clientClosed, "Channel must be closed when the OCSP query failed");
        assertTrue(exchange.events.contains(EXCEPTION), "OCSP failure must be propagated: " + exchange.events);
        assertFalse(exchange.serverReceived.toString().contains(CLIENT_SECRET),
                "Client data was sent to a server whose certificate could not be validated: " + exchange.events);
        assertFalse(exchange.clientReceived.toString().contains(SERVER_DATA),
                "Data from a server whose certificate could not be validated was processed: " + exchange.events);
        assertFalse(exchange.events.contains(READ), "Unexpected inbound data: " + exchange.events);
        assertHandshakeNotBefore(EXCEPTION, exchange.events);
    }

    /**
     * A slow OCSP responder that answers with an unsuccessful OCSP response status (internalError) must not
     * leave a window in which the client exchanges application data with the unvalidated server.
     */
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void noApplicationDataIsExchangedWhenOcspResponderReportsInternalError() throws Exception {
        TlsExchange exchange = runTlsExchange(ResponderBehaviour.INTERNAL_ERROR);

        assertTrue(exchange.serverHandshakeDone, "TLS handshake must have completed on the server");
        assertEquals(1, exchange.ocspRequests.get(), "OCSP responder must be queried");
        assertTrue(exchange.clientClosed, "Channel must be closed when the OCSP responder reported an error");
        assertTrue(exchange.events.contains(EXCEPTION), "OCSP failure must be propagated: " + exchange.events);
        assertFalse(exchange.serverReceived.toString().contains(CLIENT_SECRET),
                "Client data was sent to a server whose certificate could not be validated: " + exchange.events);
        assertFalse(exchange.clientReceived.toString().contains(SERVER_DATA),
                "Data from a server whose certificate could not be validated was processed: " + exchange.events);
        assertFalse(exchange.events.contains(READ), "Unexpected inbound data: " + exchange.events);
        assertHandshakeNotBefore(EXCEPTION, exchange.events);
    }

    /**
     * Once the certificate was rejected the validator must not let anything through that is decoded while (or
     * after) the connection is closed, e.g. data the {@link io.netty.handler.ssl.SslHandler} still had buffered.
     */
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void dataDecodedAfterRejectionIsNotDelivered() throws Exception {
        LateDataInjector injector = new LateDataInjector();
        TlsExchange exchange = runTlsExchange(ResponderBehaviour.REVOKED, injector);

        assertTrue(exchange.clientClosed, "Channel must be closed for a REVOKED certificate");
        assertTrue(exchange.events.contains("OCSP:" + OcspResponse.Status.REVOKED),
                "OCSP verdict must be delivered: " + exchange.events);
        assertFalse(injector.injected.isEmpty(), "Late data must have been injected");
        assertFalse(exchange.clientReceived.toString().contains(LATE_DATA),
                "Data decoded after the certificate was rejected was delivered: " + exchange.events);
        assertFalse(exchange.events.contains(READ), "Unexpected inbound data: " + exchange.events);
        synchronized (injector.injected) {
            for (ByteBuf buf : injector.injected) {
                assertEquals(0, buf.refCnt(), "Dropped late data must be released");
            }
        }
    }

    /**
     * For a valid certificate the handshake completion and all data that was buffered while the OCSP query was
     * in flight must be delivered once the certificate was validated.
     */
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void applicationDataIsDeliveredAfterSuccessfulValidation() throws Exception {
        TlsExchange exchange = runTlsExchange(ResponderBehaviour.GOOD);

        assertTrue(exchange.serverHandshakeDone, "TLS handshake must have completed on the server");
        assertEquals(1, exchange.ocspRequests.get(), "OCSP responder must be queried");
        assertTrue(exchange.serverGotSecret, "Client data must be sent once the certificate was validated: "
                + exchange.events);
        assertTrue(exchange.clientGotServerData, "Buffered server data must be delivered once the certificate "
                + "was validated: " + exchange.events);
        assertFalse(exchange.clientClosed, "Channel must stay open for a VALID certificate");

        int verdict = exchange.events.indexOf("OCSP:" + OcspResponse.Status.VALID);
        int handshake = exchange.events.indexOf(HANDSHAKE);
        int read = exchange.events.indexOf(READ);
        assertTrue(verdict >= 0, "OCSP verdict must be delivered: " + exchange.events);
        assertTrue(handshake > verdict, "Handshake completion must follow the OCSP verdict: " + exchange.events);
        assertTrue(read > handshake, "Inbound data must follow the handshake completion: " + exchange.events);
        assertFalse(exchange.events.contains(EXCEPTION), "Unexpected exception: " + exchange.events);
    }

    /**
     * An OCSP response with a well-formed outer {@code OCSPResp} envelope but a corrupt inner
     * {@code BasicOCSPResponse} must fail the query right away instead of leaving the connection waiting for a
     * verdict that is never delivered.
     */
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void corruptBasicResponseFailsQueryAndClosesChannel() throws Exception {
        TlsExchange exchange = runTlsExchange(ResponderBehaviour.CORRUPT_BASIC_RESPONSE);

        assertEquals(1, exchange.ocspRequests.get(), "OCSP responder must be queried");
        assertCorruptBasicResponseFailure(exchange.failure.get());
        assertFalse(exchange.events.contains("OCSP:" + OcspResponse.Status.VALID), "Unexpected verdict: "
                + exchange.events);
        assertTrue(exchange.clientClosed, "Channel must be closed for a corrupt OCSP response");
        assertFalse(exchange.serverReceived.toString().contains(CLIENT_SECRET),
                "Client data was sent to a server whose certificate could not be validated: " + exchange.events);
        assertFalse(exchange.events.contains(READ), "Unexpected inbound data: " + exchange.events);
        assertHandshakeNotBefore(EXCEPTION, exchange.events);
    }

    /**
     * Same as {@link #corruptBasicResponseFailsQueryAndClosesChannel()} but the application decides what to do,
     * so the channel stays open and it still has to be told about the failure and receive the bytes of the peer.
     */
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void corruptBasicResponseIsReportedWhenNotClosing() throws Exception {
        TlsExchange exchange = runTlsExchange(ResponderBehaviour.CORRUPT_BASIC_RESPONSE, null, false,
                DEFAULT_QUERY_TIMEOUT_MILLIS);

        assertEquals(1, exchange.ocspRequests.get(), "OCSP responder must be queried");
        assertCorruptBasicResponseFailure(exchange.failure.get());
        assertFalse(exchange.clientClosed, "Channel must not be closed");
        assertTrue(exchange.clientGotServerData, "Buffered server data must be delivered once the OCSP query "
                + "finished: " + exchange.events);
        assertHandshakeNotBefore(EXCEPTION, exchange.events);
        assertTrue(exchange.events.indexOf(READ) > exchange.events.indexOf(EXCEPTION),
                "Inbound data must follow the OCSP failure: " + exchange.events);
    }

    /**
     * The failure must be the one of decoding the corrupt {@code BasicOCSPResponse}. Just checking for an
     * {@link OCSPException} is not enough, as the failure of a query that timed out is one too and that would hide
     * a regression of the fix until the timeout kicks in.
     */
    private static void assertCorruptBasicResponseFailure(Throwable failure) {
        assertInstanceOf(OCSPException.class, failure);
        String message = failure.getMessage();
        assertNotNull(message);
        assertTrue(message.contains("problem decoding object"), message);
        assertFalse(message.contains("did not complete within"), message);
    }

    /**
     * A responder that accepts the request but never answers must not hold the connection back forever: the query
     * is failed once the configured timeout elapsed.
     */
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void unansweredQueryIsFailedAfterQueryTimeout() throws Exception {
        // Do not assert that the responder saw the request: the deadline starts with the handshake, so a long enough
        // stall of the JVM makes the query time out before the request was sent, which is fine for this test.
        TlsExchange exchange = runTlsExchange(ResponderBehaviour.NEVER_RESPOND, null, true, 500);

        assertInstanceOf(OCSPException.class, exchange.failure.get());
        assertTrue(exchange.failure.get().getMessage().contains("did not complete within 500ms"),
                exchange.failure.get().getMessage());
        assertTrue(exchange.clientClosed, "Channel must be closed when the OCSP query timed out");
        assertFalse(exchange.serverReceived.toString().contains(CLIENT_SECRET),
                "Client data was sent to a server whose certificate could not be validated: " + exchange.events);
        assertFalse(exchange.events.contains(READ), "Unexpected inbound data: " + exchange.events);
        assertHandshakeNotBefore(EXCEPTION, exchange.events);
    }

    @Test
    void queryTimeoutMustBePositive() {
        final IoTransport ioTransport = IoTransport.DEFAULT;
        final DnsNameResolver resolver = createDefaultResolver(ioTransport);
        try {
            assertThrows(IllegalArgumentException.class, new Executable() {
                @Override
                public void execute() {
                    new OcspServerCertificateValidator(true, false, ioTransport, resolver, 0);
                }
            });
        } finally {
            resolver.close();
        }
    }

    private static void assertHandshakeNotBefore(String event, List<String> events) {
        int handshake = events.indexOf(HANDSHAKE);
        int other = events.indexOf(event);
        assertTrue(other >= 0, "Missing " + event + ": " + events);
        assertTrue(handshake < 0 || handshake > other,
                "Handshake completion was propagated before the OCSP validation finished: " + events);
    }

    private enum ResponderBehaviour {
        GOOD,
        REVOKED,
        CLOSE_WITHOUT_RESPONSE,
        INTERNAL_ERROR,
        /**
         * A {@code SUCCESSFUL} response with a well-formed outer {@code OCSPResponse} whose inner
         * {@code BasicOCSPResponse} is garbage.
         */
        CORRUPT_BASIC_RESPONSE,
        /** Accepts the request but never answers it. */
        NEVER_RESPOND
    }

    /**
     * Sits between the {@link io.netty.handler.ssl.SslHandler} and the validator and fires inbound data whenever
     * the connection is closed or becomes inactive, like data that is still decoded while the connection goes away.
     */
    private static final class LateDataInjector extends ChannelDuplexHandler {
        final List<ByteBuf> injected = Collections.synchronizedList(new ArrayList<ByteBuf>());

        @Override
        public void close(ChannelHandlerContext ctx, ChannelPromise promise) throws Exception {
            inject(ctx);
            super.close(ctx, promise);
        }

        @Override
        public void channelInactive(ChannelHandlerContext ctx) throws Exception {
            inject(ctx);
            super.channelInactive(ctx);
        }

        private void inject(ChannelHandlerContext ctx) {
            ByteBuf buf = Unpooled.copiedBuffer(LATE_DATA, CharsetUtil.US_ASCII);
            injected.add(buf);
            ctx.fireChannelRead(buf);
            ctx.fireChannelReadComplete();
        }
    }

    private static final class TlsExchange {
        final List<String> events = Collections.synchronizedList(new ArrayList<String>());
        final StringBuffer serverReceived = new StringBuffer();
        final StringBuffer clientReceived = new StringBuffer();
        final AtomicInteger ocspRequests = new AtomicInteger();
        final AtomicReference<Throwable> failure = new AtomicReference<Throwable>();
        boolean serverHandshakeDone;
        boolean serverGotSecret;
        boolean clientGotServerData;
        boolean clientClosed;
    }

    /**
     * Connects a client using {@link OcspServerCertificateValidator} (with {@code closeAndThrowIfNotValid}) to a
     * local TLS server whose certificate status is served by a slow local OCSP responder. The client sends a
     * secret as soon as its handlers see the TLS handshake completion, and the server pushes data as soon as its
     * own handshake completed.
     */
    private static TlsExchange runTlsExchange(final ResponderBehaviour behaviour) throws Exception {
        return runTlsExchange(behaviour, null);
    }

    private static TlsExchange runTlsExchange(final ResponderBehaviour behaviour,
                                              final ChannelHandler interceptor) throws Exception {
        return runTlsExchange(behaviour, interceptor, true, DEFAULT_QUERY_TIMEOUT_MILLIS);
    }

    private static TlsExchange runTlsExchange(final ResponderBehaviour behaviour,
                                              final ChannelHandler interceptor,
                                              final boolean closeAndThrowIfNotValid,
                                              final long queryTimeoutMillis) throws Exception {
        final TlsExchange exchange = new TlsExchange();
        final CountDownLatch serverHandshakeLatch = new CountDownLatch(1);
        final CountDownLatch serverSecretLatch = new CountDownLatch(1);
        final CountDownLatch serverClosedLatch = new CountDownLatch(1);
        final CountDownLatch clientDataLatch = new CountDownLatch(1);

        EventLoopGroup group = new NioEventLoopGroup(2);
        EventLoopGroup ocspGroup = new NioEventLoopGroup(1);
        IoTransport ioTransport = IoTransport.create(ocspGroup.next(),
                new ReflectiveChannelFactory<SocketChannel>(NioSocketChannel.class),
                new ReflectiveChannelFactory<DatagramChannel>(NioDatagramChannel.class));
        DnsNameResolver dnsNameResolver = createDefaultResolver(ioTransport);
        Channel ocspResponder = null;
        Channel tlsServer = null;
        Channel client = null;
        try {
            final byte[][] ocspResponse = new byte[1][];
            ocspResponder = new ServerBootstrap()
                    .group(group)
                    .channel(NioServerSocketChannel.class)
                    .childHandler(new ChannelInitializer<SocketChannel>() {
                        @Override
                        protected void initChannel(SocketChannel ch) {
                            ChannelPipeline pipeline = ch.pipeline();
                            pipeline.addLast(new HttpServerCodec());
                            pipeline.addLast(new HttpObjectAggregator(64 * 1024));
                            pipeline.addLast(new SimpleChannelInboundHandler<FullHttpRequest>() {
                                @Override
                                protected void channelRead0(final ChannelHandlerContext ctx, FullHttpRequest msg) {
                                    exchange.ocspRequests.incrementAndGet();
                                    if (behaviour == ResponderBehaviour.NEVER_RESPOND) {
                                        return;
                                    }
                                    // Answer slowly, giving the peers time to (wrongly) exchange data.
                                    ctx.executor().schedule(new Runnable() {
                                        @Override
                                        public void run() {
                                            if (behaviour == ResponderBehaviour.CLOSE_WITHOUT_RESPONSE) {
                                                ctx.close();
                                                return;
                                            }
                                            FullHttpResponse response = new DefaultFullHttpResponse(
                                                    HttpVersion.HTTP_1_1, HttpResponseStatus.OK,
                                                    Unpooled.wrappedBuffer(ocspResponse[0]));
                                            response.headers()
                                                    .set(HttpHeaderNames.CONTENT_TYPE, "application/ocsp-response")
                                                    .set(HttpHeaderNames.CONTENT_LENGTH,
                                                            response.content().readableBytes());
                                            ctx.writeAndFlush(response).addListener(ChannelFutureListener.CLOSE);
                                        }
                                    }, OCSP_RESPONDER_DELAY_MILLIS, TimeUnit.MILLISECONDS);
                                }
                            });
                        }
                    })
                    .bind(NetUtil.LOCALHOST4, 0)
                    .sync()
                    .channel();
            int ocspPort = ((InetSocketAddress) ocspResponder.localAddress()).getPort();

            TestPki pki = new TestPki("http://" + NetUtil.LOCALHOST4.getHostAddress() + ':' + ocspPort + '/');
            if (behaviour == ResponderBehaviour.INTERNAL_ERROR) {
                ocspResponse[0] = new OCSPRespBuilder().build(OCSPRespBuilder.INTERNAL_ERROR, null).getEncoded();
            } else if (behaviour == ResponderBehaviour.CORRUPT_BASIC_RESPONSE) {
                // The outer OCSPResponse is valid and announces a BasicOCSPResponse, but the bytes of the latter
                // are garbage. OCSPResp.getResponseObject() fails with an OCSPException for this.
                ResponseBytes responseBytes = new ResponseBytes(OCSPObjectIdentifiers.id_pkix_ocsp_basic,
                        new DEROctetString(new byte[] { 0x01, 0x02, 0x03, 0x04 }));
                ocspResponse[0] = new OCSPResp(new OCSPResponse(
                        new OCSPResponseStatus(OCSPResponseStatus.SUCCESSFUL), responseBytes)).getEncoded();
            } else {
                ocspResponse[0] = pki.ocspResponse(behaviour == ResponderBehaviour.REVOKED);
            }

            final SslContext serverSslContext = SslContextBuilder
                    .forServer(pki.serverKeyPair.getPrivate(), pki.serverCert, pki.issuerCert)
                    .sslProvider(SslProvider.JDK)
                    .build();
            tlsServer = new ServerBootstrap()
                    .group(group)
                    .channel(NioServerSocketChannel.class)
                    .childHandler(new ChannelInitializer<SocketChannel>() {
                        @Override
                        protected void initChannel(SocketChannel ch) {
                            ch.pipeline().addLast(serverSslContext.newHandler(ch.alloc()));
                            ch.pipeline().addLast(new ChannelInboundHandlerAdapter() {
                                @Override
                                public void userEventTriggered(ChannelHandlerContext ctx, Object evt) {
                                    if (evt instanceof SslHandshakeCompletionEvent &&
                                            ((SslHandshakeCompletionEvent) evt).isSuccess()) {
                                        serverHandshakeLatch.countDown();
                                        // The server pushes data as soon as the handshake is done.
                                        ctx.writeAndFlush(Unpooled.copiedBuffer(SERVER_DATA, CharsetUtil.US_ASCII));
                                    }
                                    ctx.fireUserEventTriggered(evt);
                                }

                                @Override
                                public void channelRead(ChannelHandlerContext ctx, Object msg) {
                                    ByteBuf buf = (ByteBuf) msg;
                                    try {
                                        exchange.serverReceived.append(buf.toString(CharsetUtil.US_ASCII));
                                        if (exchange.serverReceived.toString().contains(CLIENT_SECRET)) {
                                            serverSecretLatch.countDown();
                                        }
                                    } finally {
                                        buf.release();
                                    }
                                }

                                @Override
                                public void channelInactive(ChannelHandlerContext ctx) {
                                    serverClosedLatch.countDown();
                                    ctx.fireChannelInactive();
                                }

                                @Override
                                public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
                                    ctx.close();
                                }
                            });
                        }
                    })
                    .bind(NetUtil.LOCALHOST4, 0)
                    .sync()
                    .channel();
            final int tlsPort = ((InetSocketAddress) tlsServer.localAddress()).getPort();

            // The validator looks up the issuer using the trust manager that validated the handshake.
            final TrustManagerFactory trustManagerFactory = trustManagerFactory(pki.issuerCert);
            final X509TrustManager trustManager = (X509TrustManager) trustManagerFactory.getTrustManagers()[0];
            final SslContext clientSslContext = SslContextBuilder.forClient()
                    .trustManager(trustManagerFactory)
                    .sslProvider(SslProvider.JDK)
                    .build();
            final IoTransport transport = ioTransport;
            final DnsNameResolver resolver = dnsNameResolver;
            final OcspServerCertificateValidator validator = queryTimeoutMillis == DEFAULT_QUERY_TIMEOUT_MILLIS ?
                    new OcspServerCertificateValidator(closeAndThrowIfNotValid, false, transport, resolver,
                            trustManager) :
                    new OcspServerCertificateValidator(closeAndThrowIfNotValid, false, transport, resolver,
                            trustManager, queryTimeoutMillis);
            client = new Bootstrap()
                    .group(group)
                    .channel(NioSocketChannel.class)
                    .option(ChannelOption.TCP_NODELAY, true)
                    .handler(new ChannelInitializer<SocketChannel>() {
                        @Override
                        protected void initChannel(SocketChannel ch) {
                            ChannelPipeline pipeline = ch.pipeline();
                            pipeline.addLast(clientSslContext.newHandler(ch.alloc(), "localhost", tlsPort));
                            if (interceptor != null) {
                                pipeline.addLast(interceptor);
                            }
                            pipeline.addLast(validator);
                            pipeline.addLast(new ChannelInboundHandlerAdapter() {
                                @Override
                                public void userEventTriggered(ChannelHandlerContext ctx, Object evt) {
                                    if (evt instanceof SslHandshakeCompletionEvent) {
                                        if (((SslHandshakeCompletionEvent) evt).isSuccess()) {
                                            exchange.events.add(HANDSHAKE);
                                            // Like an application would do: use the connection once the
                                            // handshake is reported as done.
                                            ctx.writeAndFlush(
                                                    Unpooled.copiedBuffer(CLIENT_SECRET, CharsetUtil.US_ASCII));
                                        }
                                    } else if (evt instanceof OcspValidationEvent) {
                                        exchange.events.add(
                                                "OCSP:" + ((OcspValidationEvent) evt).response().status());
                                    }
                                    ctx.fireUserEventTriggered(evt);
                                }

                                @Override
                                public void channelRead(ChannelHandlerContext ctx, Object msg) {
                                    ByteBuf buf = (ByteBuf) msg;
                                    try {
                                        exchange.events.add(READ);
                                        exchange.clientReceived.append(buf.toString(CharsetUtil.US_ASCII));
                                        if (exchange.clientReceived.toString().contains(SERVER_DATA)) {
                                            clientDataLatch.countDown();
                                        }
                                    } finally {
                                        buf.release();
                                    }
                                }

                                @Override
                                public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
                                    exchange.failure.compareAndSet(null, cause);
                                    exchange.events.add(EXCEPTION);
                                }
                            });
                        }
                    })
                    .connect(NetUtil.LOCALHOST4, tlsPort)
                    .sync()
                    .channel();

            exchange.serverHandshakeDone = serverHandshakeLatch.await(20, TimeUnit.SECONDS);
            if (behaviour == ResponderBehaviour.GOOD || !closeAndThrowIfNotValid) {
                exchange.serverGotSecret = serverSecretLatch.await(20, TimeUnit.SECONDS);
                exchange.clientGotServerData = clientDataLatch.await(20, TimeUnit.SECONDS);
                exchange.clientClosed = !client.isOpen();
            } else {
                exchange.clientClosed = client.closeFuture().await(20, TimeUnit.SECONDS);
                // Wait until the server saw the connection going away so it had every chance to receive data.
                serverClosedLatch.await(10, TimeUnit.SECONDS);
                exchange.serverGotSecret = serverSecretLatch.getCount() == 0;
                exchange.clientGotServerData = clientDataLatch.getCount() == 0;
            }
            return exchange;
        } finally {
            if (client != null) {
                client.close().syncUninterruptibly();
            }
            if (tlsServer != null) {
                tlsServer.close().syncUninterruptibly();
            }
            if (ocspResponder != null) {
                ocspResponder.close().syncUninterruptibly();
            }
            dnsNameResolver.close();
            group.shutdownGracefully(0, 1, TimeUnit.SECONDS).syncUninterruptibly();
            ocspGroup.shutdownGracefully(0, 1, TimeUnit.SECONDS).syncUninterruptibly();
        }
    }

    /**
     * An issuer CA and a server certificate issued by it that points to the given OCSP responder.
     */
    static final class TestPki {
        final KeyPair issuerKeyPair;
        final X509Certificate issuerCert;
        final KeyPair serverKeyPair;
        final X509Certificate serverCert;

        TestPki(String ocspUrl) throws Exception {
            long now = System.currentTimeMillis();
            Date notBefore = new Date(now - TimeUnit.DAYS.toMillis(1));
            Date notAfter = new Date(now + TimeUnit.DAYS.toMillis(1));

            issuerKeyPair = newKeyPair();
            X500Name issuerName = new X500Name("CN=OcspTestIssuerCA");
            X509v3CertificateBuilder issuerBuilder = new JcaX509v3CertificateBuilder(issuerName,
                    BigInteger.ONE, notBefore, notAfter, issuerName, issuerKeyPair.getPublic());
            issuerBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
            issuerBuilder.addExtension(Extension.keyUsage, true,
                    new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign | KeyUsage.digitalSignature));
            issuerCert = sign(issuerBuilder, issuerKeyPair.getPrivate());

            serverKeyPair = newKeyPair();
            X509v3CertificateBuilder serverBuilder = new JcaX509v3CertificateBuilder(issuerName,
                    BigInteger.valueOf(2), notBefore, notAfter, new X500Name("CN=localhost"),
                    serverKeyPair.getPublic());
            serverBuilder.addExtension(Extension.subjectAlternativeName, false,
                    new GeneralNames(new GeneralName(GeneralName.dNSName, "localhost")));
            serverBuilder.addExtension(Extension.authorityInfoAccess, false,
                    new AuthorityInformationAccess(new AccessDescription(AccessDescription.id_ad_ocsp,
                            new GeneralName(GeneralName.uniformResourceIdentifier, ocspUrl))));
            serverCert = sign(serverBuilder, issuerKeyPair.getPrivate());
        }

        /**
         * Build an OCSP response for the server certificate, signed by the issuer.
         */
        byte[] ocspResponse(boolean revoked) throws Exception {
            long now = System.currentTimeMillis();
            return ocspResponse(revoked, new Date(now - TimeUnit.MINUTES.toMillis(1)),
                    new Date(now + TimeUnit.HOURS.toMillis(1)));
        }

        /**
         * Build an OCSP response for the server certificate, signed by the issuer, with the given
         * {@code thisUpdate} and {@code nextUpdate}. A {@code null} {@code nextUpdate} omits the OPTIONAL field.
         */
        byte[] ocspResponse(boolean revoked, Date thisUpdate, Date nextUpdate) throws Exception {
            JcaX509CertificateHolder issuerHolder = new JcaX509CertificateHolder(issuerCert);
            CertificateID certificateId = new CertificateID(
                    new JcaDigestCalculatorProviderBuilder().build().get(CertificateID.HASH_SHA1),
                    issuerHolder, serverCert.getSerialNumber());

            long now = System.currentTimeMillis();
            CertificateStatus status = revoked ?
                    new RevokedStatus(new Date(now - TimeUnit.DAYS.toMillis(1)), CRLReason.keyCompromise) :
                    CertificateStatus.GOOD;
            BasicOCSPRespBuilder builder = new BasicOCSPRespBuilder(new RespID(issuerHolder.getSubject()));
            builder.addResponse(certificateId, status, thisUpdate, nextUpdate, (Extensions) null);
            ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(issuerKeyPair.getPrivate());
            BasicOCSPResp basicResponse = builder.build(signer, new X509CertificateHolder[] { issuerHolder },
                    new Date(now));
            return new OCSPRespBuilder().build(OCSPRespBuilder.SUCCESSFUL, basicResponse).getEncoded();
        }

        private static KeyPair newKeyPair() throws Exception {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        }

        private static X509Certificate sign(X509v3CertificateBuilder builder, PrivateKey key) throws Exception {
            ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(key);
            return new JcaX509CertificateConverter().getCertificate(builder.build(signer));
        }
    }

    /**
     * While the OCSP query is in flight the validator must not ask for more data from the peer: no {@code read()}
     * may pass it towards the {@link io.netty.handler.ssl.SslHandler} until the certificate was validated, and the
     * read that was held back must be issued once the validation is done.
     */
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void readIsHeldBackWhileOcspQueryIsInProgress() throws Exception {
        ReadRequestRecorder recorder = new ReadRequestRecorder();
        TlsExchange exchange = runTlsExchange(ResponderBehaviour.GOOD, recorder);

        assertTrue(exchange.serverHandshakeDone, "TLS handshake must have completed on the server");
        assertEquals(1, exchange.ocspRequests.get(), "OCSP responder must be queried");
        assertTrue(recorder.handshakeDone, "TLS handshake must have completed on the client");
        assertEquals(0, recorder.readsWhileValidating.get(),
                "read() was propagated while the OCSP query was in progress");
        assertTrue(recorder.readsAfterValidation.get() > 0,
                "The held back read() must be issued once the certificate was validated");
        assertTrue(exchange.clientGotServerData, "Buffered server data must be delivered once the certificate "
                + "was validated: " + exchange.events);
        assertFalse(exchange.clientClosed, "Channel must stay open for a VALID certificate");
    }

    /**
     * Sits between the {@link io.netty.handler.ssl.SslHandler} and the validator and counts every {@code read()}
     * the validator lets through after the TLS handshake completed, split by whether the validator was still busy
     * with the OCSP query (it removes itself from the pipeline once a certificate was validated).
     */
    private static final class ReadRequestRecorder extends ChannelDuplexHandler {
        final AtomicInteger readsWhileValidating = new AtomicInteger();
        final AtomicInteger readsAfterValidation = new AtomicInteger();
        volatile boolean handshakeDone;

        @Override
        public void userEventTriggered(ChannelHandlerContext ctx, Object evt) throws Exception {
            if (evt instanceof SslHandshakeCompletionEvent && ((SslHandshakeCompletionEvent) evt).isSuccess()) {
                handshakeDone = true;
            }
            super.userEventTriggered(ctx, evt);
        }

        @Override
        public void read(ChannelHandlerContext ctx) throws Exception {
            if (handshakeDone) {
                if (ctx.pipeline().get(OcspServerCertificateValidator.class) != null) {
                    readsWhileValidating.incrementAndGet();
                } else {
                    readsAfterValidation.incrementAndGet();
                }
            }
            super.read(ctx);
        }
    }

    /**
     * A revoked certificate is revoked regardless of its nextUpdate field.
     */
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void revokedCertificateIsReportedWhenResponseHasNextUpdate() throws Exception {
        ResponseSpec responseSpec = new ResponseSpec(
                true /*revoked*/, FRESH_THIS_UPDATE_AGE_MILLIS, NEXT_UPDATE_AHEAD_MILLIS);
        validateCertificate(responseSpec, new OutcomeAssertions() {
            @Override
            public void accept(ValidationOutcome outcome) {
                assertEquals(1, outcome.ocspRequests, "OCSP responder must be queried");
                assertTrue(outcome.verdictReceived, "Must deliver verdict to the application");
                assertEquals(OcspResponse.Status.REVOKED, outcome.status);
                assertTrue(outcome.channelClosedFuture.awaitUninterruptibly(10, TimeUnit.SECONDS),
                        "Channel must be closed for a REVOKED certificate");
                assertInstanceOf(OCSPException.class, outcome.failure);
            }
        });
    }

    /**
     * The nextUpdate field is OPTIONAL (RFC 6960 section 4.2.1).
     * When it is omitted the validator must still tell the application what happened, either by firing an
     * {@link OcspValidationEvent} or by firing an exception.
     */
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void revokedCertificateIsReportedWhenResponseHasNoNextUpdate() throws Exception {
        validateCertificate(new ResponseSpec(true, FRESH_THIS_UPDATE_AGE_MILLIS, null), new OutcomeAssertions() {
            @Override
            public void accept(ValidationOutcome outcome) {
                assertEquals(1, outcome.ocspRequests, "OCSP responder must be queried");
                assertTrue(outcome.verdictReceived,
                        "OCSP validation result was silently dropped: neither an OcspValidationEvent nor an " +
                                "exception was delivered for an OCSP response without 'nextUpdate'");
                // Whatever the verdict is, the revoked certificate must never be reported as valid.
                assertNotEquals(OcspResponse.Status.VALID, outcome.status);
            }
        });
    }

    /**
     * RFC 6960 section 4.2.2.1: an absent {@code nextUpdate} means newer information is available all the time,
     * so such a response is current rather than unusable.
     */
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void recentResponseWithoutNextUpdateIsAccepted() throws Exception {
        validateCertificate(new ResponseSpec(false, FRESH_THIS_UPDATE_AGE_MILLIS, null), new OutcomeAssertions() {
            @Override
            public void accept(ValidationOutcome outcome) {
                assertEquals(1, outcome.ocspRequests, "OCSP responder must be queried");
                assertTrue(outcome.verdictReceived, "Must deliver verdict to the application");
                assertEquals(OcspResponse.Status.VALID, outcome.status);
                assertNull(outcome.failure);
            }
        });
    }

    /**
     * RFC 6960 section 3.2 (5): {@code thisUpdate} must be "sufficiently recent". With {@code nextUpdate} absent
     * it is the only bound on the age of the response, and so the only thing preventing replay of an old but
     * genuinely signed response.
     */
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void staleResponseWithoutNextUpdateIsRejected() throws Exception {
        validateCertificate(new ResponseSpec(false, STALE_THIS_UPDATE_AGE_MILLIS, null), new OutcomeAssertions() {
            @Override
            public void accept(ValidationOutcome outcome) {
                assertEquals(1, outcome.ocspRequests, "OCSP responder must be queried");
                assertNotEquals(OcspResponse.Status.VALID, outcome.status,
                        "Must not accept an out-of-date OCSP response without 'nextUpdate' as valid");
                assertNotNull(outcome.failure, "No exception was delivered for an out-of-date OCSP response");
                assertTrue(outcome.channelClosedFuture.awaitUninterruptibly(10, TimeUnit.SECONDS),
                        "Channel was not closed for an out-of-date OCSP response");
            }
        });
    }

    /**
     * A present {@code nextUpdate} extends the validity interval past {@code thisUpdate}, which is what keeps the
     * age bound from rejecting the long-lived responses that real CAs serve.
     */
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void oldResponseWithValidNextUpdateIsAccepted() throws Exception {
        ResponseSpec responseSpec = new ResponseSpec(
                false, OLD_THIS_UPDATE_AGE_MILLIS, NEXT_UPDATE_AHEAD_MILLIS);
        validateCertificate(responseSpec, new OutcomeAssertions() {
            @Override
            public void accept(ValidationOutcome outcome) {
                assertEquals(1, outcome.ocspRequests, "OCSP responder must be queried");
                assertTrue(outcome.verdictReceived, "Must deliver verdict to the application");
                assertEquals(OcspResponse.Status.VALID, outcome.status,
                        "A response that is still within its nextUpdate window was not accepted");
                assertNull(outcome.failure);
            }
        });
    }

    /**
     * An expired response, whose {@code nextUpdate} already passed, must be rejected. Otherwise an old but genuinely
     * signed {@code GOOD} response can be replayed for a certificate that has been revoked since.
     */
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void expiredResponseIsRejected() throws Exception {
        ResponseSpec responseSpec = new ResponseSpec(
                false, OLD_THIS_UPDATE_AGE_MILLIS, -STALE_THIS_UPDATE_AGE_MILLIS);
        validateCertificate(responseSpec, new OutcomeAssertions() {
            @Override
            public void accept(ValidationOutcome outcome) {
                assertEquals(1, outcome.ocspRequests, "OCSP responder must be queried");
                assertTrue(outcome.channelClosedFuture.awaitUninterruptibly(10, TimeUnit.SECONDS),
                        "Channel was not closed for an expired OCSP response");
                assertNotEquals(OcspResponse.Status.VALID, outcome.status,
                        "Must not accept an expired OCSP response as valid");
                assertInstanceOf(IllegalStateException.class, outcome.failure,
                        "No out-of-date exception was delivered for an expired OCSP response");
            }
        });
    }

    /**
     * Same as {@link #expiredResponseIsRejected()} but the application decides what to do with the verdict, so the
     * channel stays open. The application must be told that the response is out-of-date and must never be handed a
     * {@code VALID} verdict for the replayed response.
     */
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void expiredResponseIsNotReportedAsValidWhenNotClosing() throws Exception {
        ResponseSpec responseSpec = new ResponseSpec(
                false, OLD_THIS_UPDATE_AGE_MILLIS, -STALE_THIS_UPDATE_AGE_MILLIS);
        validateCertificate(responseSpec, false, new OutcomeAssertions() {
            @Override
            public void accept(ValidationOutcome outcome) {
                assertEquals(1, outcome.ocspRequests, "OCSP responder must be queried");
                assertTrue(outcome.verdictReceived, "Must deliver verdict to the application");
                assertInstanceOf(IllegalStateException.class, outcome.failure,
                        "No out-of-date exception was delivered for an expired OCSP response");
                assertNotEquals(OcspResponse.Status.VALID, outcome.status,
                        "An expired OCSP response was reported as valid");
            }
        });
    }

    /**
     * A response whose {@code thisUpdate} lies further in the future than the tolerated clock skew is not valid
     * yet, and must be rejected.
     */
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void responseFromTheFutureIsRejected() throws Exception {
        ResponseSpec responseSpec = new ResponseSpec(
                false, -STALE_THIS_UPDATE_AGE_MILLIS, 2 * STALE_THIS_UPDATE_AGE_MILLIS);
        validateCertificate(responseSpec, new OutcomeAssertions() {
            @Override
            public void accept(ValidationOutcome outcome) {
                assertEquals(1, outcome.ocspRequests, "OCSP responder must be queried");
                assertTrue(outcome.channelClosedFuture.awaitUninterruptibly(10, TimeUnit.SECONDS),
                        "Channel was not closed for an OCSP response that is not valid yet");
                assertNotEquals(OcspResponse.Status.VALID, outcome.status,
                        "Must not accept an OCSP response that is not valid yet");
                assertInstanceOf(IllegalStateException.class, outcome.failure,
                        "No out-of-date exception was delivered for an OCSP response that is not valid yet");
            }
        });
    }

    /**
     * A response whose {@code thisUpdate} lies slightly in the future, within the tolerated clock skew, must be
     * accepted.
     */
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void responseWithinClockSkewIsAccepted() throws Exception {
        ResponseSpec responseSpec = new ResponseSpec(
                false, -TimeUnit.MINUTES.toMillis(5), NEXT_UPDATE_AHEAD_MILLIS);
        validateCertificate(responseSpec, new OutcomeAssertions() {
            @Override
            public void accept(ValidationOutcome outcome) {
                assertEquals(1, outcome.ocspRequests, "OCSP responder must be queried");
                assertTrue(outcome.verdictReceived, "Must deliver verdict to the application");
                assertEquals(OcspResponse.Status.VALID, outcome.status,
                        "A response within the tolerated clock skew was not accepted");
                assertNull(outcome.failure);
            }
        });
    }

    /**
     * Performs a TLS handshake against a local server whose certificate status is served by a local OCSP
     * responder, using {@link OcspServerCertificateValidator} with {@code closeAndThrowIfNotValid} enabled,
     * and collects what the application was told.
     *
     * @param spec describes the OCSP response the responder will serve
     * @param assertions the assertions to verify on the {@link ValidationOutcome}
     */
    private static void validateCertificate(ResponseSpec spec, OutcomeAssertions assertions) throws Exception {
        validateCertificate(spec, true, assertions);
    }

    /**
     * Performs a TLS handshake against a local server whose certificate status is served by a local OCSP
     * responder, using {@link OcspServerCertificateValidator}, and collects what the application was told.
     *
     * @param spec describes the OCSP response the responder will serve
     * @param closeAndThrowIfNotValid passed on to the {@link OcspServerCertificateValidator}
     * @param assertions the assertions to verify on the {@link ValidationOutcome}
     */
    private static void validateCertificate(ResponseSpec spec, final boolean closeAndThrowIfNotValid,
                                            OutcomeAssertions assertions) throws Exception {
        EventLoopGroup group = new NioEventLoopGroup(2);
        EventLoopGroup ocspGroup = new NioEventLoopGroup(1);
        final IoTransport ioTransport = IoTransport.create(ocspGroup.next(),
                new ReflectiveChannelFactory<SocketChannel>(NioSocketChannel.class),
                new ReflectiveChannelFactory<DatagramChannel>(NioDatagramChannel.class));
        final DnsNameResolver dnsNameResolver = createDefaultResolver(ioTransport);
        Channel ocspResponder = null;
        Channel tlsServer = null;
        Channel client = null;
        try {
            final AtomicReference<byte[]> ocspResponseBytes = new AtomicReference<byte[]>();
            final AtomicInteger ocspRequests = new AtomicInteger();

            // Local OCSP responder. It always answers with the response bytes prepared below.
            ocspResponder = new ServerBootstrap()
                    .group(group)
                    .channel(NioServerSocketChannel.class)
                    .childHandler(new ChannelInitializer<SocketChannel>() {
                        @Override
                        protected void initChannel(SocketChannel ch) {
                            ChannelPipeline pipeline = ch.pipeline();
                            pipeline.addLast(new HttpServerCodec());
                            pipeline.addLast(new HttpObjectAggregator(64 * 1024));
                            pipeline.addLast(new SimpleChannelInboundHandler<FullHttpRequest>() {
                                @Override
                                protected void channelRead0(ChannelHandlerContext ctx, FullHttpRequest msg) {
                                    ocspRequests.incrementAndGet();
                                    FullHttpResponse response = new DefaultFullHttpResponse(HttpVersion.HTTP_1_1,
                                            HttpResponseStatus.OK,
                                            Unpooled.wrappedBuffer(ocspResponseBytes.get()));
                                    response.headers()
                                            .set(HttpHeaderNames.CONTENT_TYPE, "application/ocsp-response")
                                            .set(HttpHeaderNames.CONTENT_LENGTH,
                                                    response.content().readableBytes());
                                    ctx.writeAndFlush(response).addListener(ChannelFutureListener.CLOSE);
                                }
                            });
                        }
                    })
                    .bind(NetUtil.LOCALHOST4, 0)
                    .sync()
                    .channel();
            int ocspPort = ((InetSocketAddress) ocspResponder.localAddress()).getPort();

            // The server certificate points at our local OCSP responder using the AIA extension.
            TestPki pki = new TestPki("http://" + NetUtil.LOCALHOST4.getHostAddress() + ':' + ocspPort + '/');
            ocspResponseBytes.set(ocspResponse(pki, spec));

            final SslContext serverSslContext = SslContextBuilder
                    .forServer(pki.serverKeyPair.getPrivate(), pki.serverCert, pki.issuerCert)
                    .sslProvider(SslProvider.JDK)
                    .build();
            tlsServer = new ServerBootstrap()
                    .group(group)
                    .channel(NioServerSocketChannel.class)
                    .childHandler(new ChannelInitializer<SocketChannel>() {
                        @Override
                        protected void initChannel(SocketChannel ch) {
                            ch.pipeline().addLast(serverSslContext.newHandler(ch.alloc()));
                        }
                    })
                    .bind(NetUtil.LOCALHOST4, 0)
                    .sync()
                    .channel();
            final int tlsPort = ((InetSocketAddress) tlsServer.localAddress()).getPort();

            // The validator looks up the issuer using the trust manager that validated the handshake.
            final TrustManagerFactory trustManagerFactory = trustManagerFactory(pki.issuerCert);
            final X509TrustManager trustManager = (X509TrustManager) trustManagerFactory.getTrustManagers()[0];
            final SslContext clientSslContext = SslContextBuilder.forClient()
                    .trustManager(trustManagerFactory)
                    .sslProvider(SslProvider.JDK)
                    .build();

            final ValidationOutcome outcome = new ValidationOutcome();
            final CountDownLatch verdictLatch = new CountDownLatch(1);
            client = new Bootstrap()
                    .group(group)
                    .channel(NioSocketChannel.class)
                    .option(ChannelOption.TCP_NODELAY, true)
                    .handler(new ChannelInitializer<SocketChannel>() {
                        @Override
                        protected void initChannel(SocketChannel ch) {
                            ChannelPipeline pipeline = ch.pipeline();
                            pipeline.addLast(clientSslContext.newHandler(ch.alloc(), "localhost", tlsPort));
                            pipeline.addLast(new OcspServerCertificateValidator(
                                    closeAndThrowIfNotValid, false, ioTransport, dnsNameResolver, trustManager));
                            pipeline.addLast(new ChannelInboundHandlerAdapter() {
                                @Override
                                public void userEventTriggered(ChannelHandlerContext ctx, Object evt) {
                                    if (evt instanceof OcspValidationEvent) {
                                        outcome.status = ((OcspValidationEvent) evt).response().status();
                                        verdictLatch.countDown();
                                    }
                                    ctx.fireUserEventTriggered(evt);
                                }

                                @Override
                                public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
                                    if (outcome.failure == null) {
                                        outcome.failure = cause;
                                    }
                                    verdictLatch.countDown();
                                }
                            });
                        }
                    })
                    .connect(NetUtil.LOCALHOST4, tlsPort)
                    .sync()
                    .channel();

            outcome.verdictReceived = verdictLatch.await(20, TimeUnit.SECONDS);
            outcome.channelClosedFuture = client.closeFuture();
            outcome.ocspRequests = ocspRequests.get();
            assertions.accept(outcome);
        } finally {
            if (client != null) {
                client.close().syncUninterruptibly();
            }
            if (tlsServer != null) {
                tlsServer.close().syncUninterruptibly();
            }
            if (ocspResponder != null) {
                ocspResponder.close().syncUninterruptibly();
            }
            dnsNameResolver.close();
            group.shutdownGracefully(0, 1, TimeUnit.SECONDS).syncUninterruptibly();
            ocspGroup.shutdownGracefully(0, 1, TimeUnit.SECONDS).syncUninterruptibly();
        }
    }

    /**
     * Build a signed OCSP response for the server certificate of the given {@link TestPki}, as described by the
     * given {@link ResponseSpec}.
     */
    private static byte[] ocspResponse(TestPki pki, ResponseSpec spec) throws Exception {
        long now = System.currentTimeMillis();
        Date thisUpdate = new Date(now - spec.thisUpdateAgeMillis);
        Date nextUpdate = spec.nextUpdateOffsetMillis == null ? null :
                new Date(now + spec.nextUpdateOffsetMillis);
        return pki.ocspResponse(spec.revoked, thisUpdate, nextUpdate);
    }

    /**
     * Describes the OCSP response the test responder should serve.
     */
    private static final class ResponseSpec {
        private final boolean revoked;
        private final long thisUpdateAgeMillis;
        private final Long nextUpdateOffsetMillis;

        /**
         * @param revoked                if {@code true} the certificate is reported as {@code REVOKED},
         *                               otherwise as {@code GOOD}
         * @param thisUpdateAgeMillis    how long ago {@code thisUpdate} is; a negative value puts it in the future
         * @param nextUpdateOffsetMillis how far ahead of now {@code nextUpdate} is; a negative value puts it in
         *                               the past, and {@code null} omits the OPTIONAL field entirely
         */
        ResponseSpec(boolean revoked, long thisUpdateAgeMillis, Long nextUpdateOffsetMillis) {
            this.revoked = revoked;
            this.thisUpdateAgeMillis = thisUpdateAgeMillis;
            this.nextUpdateOffsetMillis = nextUpdateOffsetMillis;
        }
    }

    private static final class ValidationOutcome {
        volatile OcspResponse.Status status;
        volatile Throwable failure;
        volatile boolean verdictReceived;
        volatile ChannelFuture channelClosedFuture;
        volatile int ocspRequests;
    }

    /**
     * The assertions to verify on a {@link ValidationOutcome}, while the connection is still in place.
     */
    private interface OutcomeAssertions {
        void accept(ValidationOutcome outcome);
    }
}
