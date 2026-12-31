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
import io.netty.handler.ssl.util.InsecureTrustManagerFactory;
import io.netty.resolver.dns.DnsNameResolver;
import io.netty.util.CharsetUtil;
import io.netty.util.NetUtil;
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
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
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
import org.bouncycastle.cert.ocsp.OCSPResp;
import org.bouncycastle.cert.ocsp.OCSPRespBuilder;
import org.bouncycastle.cert.ocsp.RespID;
import org.bouncycastle.cert.ocsp.RevokedStatus;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.function.Executable;

import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static io.netty.handler.ssl.ocsp.OcspServerCertificateValidator.createDefaultResolver;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OcspServerCertificateValidatorTest {

    private static final String CLIENT_SECRET = "SECRET_DATA";
    private static final String SERVER_DATA = "SERVER_DATA";
    private static final String HANDSHAKE = "HANDSHAKE";
    private static final String READ = "READ";
    private static final String EXCEPTION = "EXCEPTION";
    private static final String LATE_DATA = "LATE_DATA";
    private static final long OCSP_RESPONDER_DELAY_MILLIS = 500;
    // Same as the default of OcspServerCertificateValidator.
    private static final long DEFAULT_QUERY_TIMEOUT_MILLIS = 10000;

    @Test
    @Disabled("Depends on the live www.digicert.com / ocsp.digicert.com hosts, which intermittently refuse " +
            "connections from CI runners")
    void connectUsingHttpAndValidateCertificateUsingOcspTest() throws Exception {
        final AtomicBoolean ocspStatus = new AtomicBoolean();
        EventLoopGroup eventLoopGroup = new NioEventLoopGroup();

        try {
            final CountDownLatch latch = new CountDownLatch(1);
            final SslContext sslContext = SslContextBuilder.forClient()
                    .trustManager(InsecureTrustManagerFactory.INSTANCE)
                    .build();

            Bootstrap bootstrap = new Bootstrap()
                    .group(eventLoopGroup)
                    .channel(NioSocketChannel.class)
                    .option(ChannelOption.TCP_NODELAY, true)
                    .handler(new ChannelInitializer<SocketChannel>() {
                        @Override
                        protected void initChannel(SocketChannel ch) {
                            ChannelPipeline pipeline = ch.pipeline();
                            pipeline.addLast(sslContext.newHandler(ch.alloc(), "www.digicert.com", 443));
                            pipeline.addLast(new OcspServerCertificateValidator(false));
                            pipeline.addLast(new SimpleChannelInboundHandler<Object>() {
                                @Override
                                protected void channelRead0(ChannelHandlerContext ctx, Object msg) {
                                    // NOOP
                                }

                                @Override
                                public void userEventTriggered(ChannelHandlerContext ctx, Object evt) {
                                    if (evt instanceof OcspValidationEvent) {
                                        OcspValidationEvent event = (OcspValidationEvent) evt;

                                        ocspStatus.set(event.response().status() == OcspResponse.Status.VALID);
                                        ctx.channel().close();
                                        latch.countDown();
                                    }
                                }
                            });
                        }
                    });

            ChannelFuture channelFuture = bootstrap.connect("www.digicert.com", 443);
            channelFuture.sync();

            // Wait for maximum of 1 minute for Ocsp validation to happen
            latch.await(1, TimeUnit.MINUTES);
            assertTrue(ocspStatus.get());

            // Wait for Channel to be closed
            channelFuture.channel().closeFuture().sync();
        } finally {
            eventLoopGroup.shutdownGracefully();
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

            final SslContext clientSslContext = SslContextBuilder.forClient()
                    .trustManager(InsecureTrustManagerFactory.INSTANCE)
                    .sslProvider(SslProvider.JDK)
                    .build();
            final IoTransport transport = ioTransport;
            final DnsNameResolver resolver = dnsNameResolver;
            final OcspServerCertificateValidator validator = queryTimeoutMillis == DEFAULT_QUERY_TIMEOUT_MILLIS ?
                    new OcspServerCertificateValidator(closeAndThrowIfNotValid, false, transport, resolver) :
                    new OcspServerCertificateValidator(closeAndThrowIfNotValid, false, transport, resolver,
                            queryTimeoutMillis);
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
            JcaX509CertificateHolder issuerHolder = new JcaX509CertificateHolder(issuerCert);
            CertificateID certificateId = new CertificateID(
                    new JcaDigestCalculatorProviderBuilder().build().get(CertificateID.HASH_SHA1),
                    issuerHolder, serverCert.getSerialNumber());

            long now = System.currentTimeMillis();
            CertificateStatus status = revoked ?
                    new RevokedStatus(new Date(now - TimeUnit.DAYS.toMillis(1)), CRLReason.keyCompromise) :
                    CertificateStatus.GOOD;
            BasicOCSPRespBuilder builder = new BasicOCSPRespBuilder(new RespID(issuerHolder.getSubject()));
            builder.addResponse(certificateId, status, new Date(now - TimeUnit.MINUTES.toMillis(1)),
                    new Date(now + TimeUnit.HOURS.toMillis(1)), (Extensions) null);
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
}
