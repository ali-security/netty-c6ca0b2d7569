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
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import io.netty.handler.codec.http.FullHttpRequest;
import io.netty.handler.codec.http.HttpObjectAggregator;
import io.netty.handler.codec.http.HttpServerCodec;
import io.netty.handler.ssl.ocsp.OcspServerCertificateValidatorTest.TestPki;
import io.netty.resolver.dns.DnsNameResolver;
import io.netty.util.NetUtil;
import io.netty.util.concurrent.Promise;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.OCSPException;
import org.bouncycastle.cert.ocsp.OCSPResp;
import org.junit.jupiter.api.Test;

import javax.net.ssl.HttpsURLConnection;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URL;
import java.nio.channels.ClosedChannelException;
import java.security.cert.X509Certificate;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

import static io.netty.handler.ssl.ocsp.OcspServerCertificateValidator.createDefaultResolver;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OcspClientTest {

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
}
