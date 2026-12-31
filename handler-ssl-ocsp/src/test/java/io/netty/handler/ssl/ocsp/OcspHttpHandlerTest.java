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

import io.netty.buffer.Unpooled;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.util.concurrent.Promise;
import org.bouncycastle.cert.ocsp.OCSPException;
import org.bouncycastle.cert.ocsp.OCSPResp;
import org.junit.jupiter.api.Test;

import java.nio.channels.ClosedChannelException;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OcspHttpHandlerTest {

    /**
     * An OCSP responder that never answers must not stall the certificate validation (and so the connection
     * that waits for it) forever.
     */
    @Test
    void failsWhenResponseIsNotReceivedInTime() {
        EmbeddedChannel channel = new EmbeddedChannel();
        Promise<OCSPResp> promise = channel.eventLoop().newPromise();
        channel.pipeline().addLast(new OcspHttpHandler(promise, 1000));

        // Sending the request starts the timeout.
        assertTrue(channel.writeOutbound(Unpooled.wrappedBuffer(new byte[] { 1 })));

        channel.advanceTimeBy(500, TimeUnit.MILLISECONDS);
        channel.runScheduledPendingTasks();
        assertFalse(promise.isDone());
        assertTrue(channel.isOpen());

        channel.advanceTimeBy(600, TimeUnit.MILLISECONDS);
        channel.runScheduledPendingTasks();
        assertTrue(promise.isDone());
        assertInstanceOf(OCSPException.class, promise.cause());
        assertFalse(channel.isOpen());
        channel.finishAndReleaseAll();
    }

    /**
     * An OCSP responder that closes the connection without an answer must fail the query right away.
     */
    @Test
    void failsWhenConnectionIsClosedWithoutResponse() {
        EmbeddedChannel channel = new EmbeddedChannel();
        Promise<OCSPResp> promise = channel.eventLoop().newPromise();
        channel.pipeline().addLast(new OcspHttpHandler(promise, 10000));
        assertTrue(channel.writeOutbound(Unpooled.wrappedBuffer(new byte[] { 1 })));

        channel.close().syncUninterruptibly();
        assertTrue(promise.isDone());
        assertInstanceOf(ClosedChannelException.class, promise.cause());
        channel.finishAndReleaseAll();
    }
}
