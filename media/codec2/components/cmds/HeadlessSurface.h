/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef HEADLESS_SURFACE_H
#define HEADLESS_SURFACE_H

#include <functional>
#include <stdint.h>
#include <memory>
#include <utils/StrongPointer.h>
#include <gui/BufferItemConsumer.h>
#include <gui/Surface.h>

namespace android {

/**
 * HeadlessSurface acts as a local, process-internal bridge between a Surface
 * (producer) and a BufferItemConsumer (consumer). It is used for headless
 * playback verification of media codecs without rendering to a physical display.
 *
 * Design Notes:
 *
 * 1. Dummy StubSurfaceListener:
 *    The Surface::connect() producer-side API strictly requires a non-null
 *    SurfaceListener to connect. Since we consume and release buffers in the
 *    same process, we do not need standard producer-side lifecycle callbacks.
 *    We pass a pre-defined `StubSurfaceListener` (included from <gui/Surface.h>)
 *    which safely does nothing, satisfying the connection constraint.
 *
 * 2. Consumer Listener (FrameListener) Pipeline:
 *    The buffer tracking loop is driven entirely by the consumer side:
 *    - Decoder queues a graphic block to the Surface (producer).
 *    - BufferItemConsumer (consumer) receives the block, triggering
 *      `FrameListener::onFrameAvailable` (consumer listener).
 *    - Inside the consumer listener, we immediately acquire the buffer (draining it)
 *      and release it back to the BufferQueue pool so it can be reused.
 *    - Right upon release, we execute `mOnBufferReleased` callback, notifying the
 *      Codec2 client component directly that the slot is free.
 *    This avoids unnecessary asynchronous IPC/binder roundtrips.
 */
class HeadlessSurface : public std::enable_shared_from_this<HeadlessSurface> {
public:
    /**
     * Factory method to create and initialize a HeadlessSurface.
     * Ensures the instance is safely managed by std::shared_ptr (enabling weak_ptr callbacks).
     * @return std::shared_ptr pointing to the initialized HeadlessSurface.
     */
    static std::shared_ptr<HeadlessSurface> Create();
    ~HeadlessSurface();

    /**
     * Configure the queue parameters for the underling Surface.
     * @param maxDequeueBuffers The maximum number of buffers that can be
     *                           in-flight/dequeued simultaneously.
     * @param dequeueTimeoutNs The timeout for dequeue operations in nanoseconds.
     */
    void configure(int maxDequeueBuffers, int64_t dequeueTimeoutNs);

    /**
     * Register a callback to be notified when a buffer has been released back to the pool.
     * Used by the player to notify the Codec2 client component of buffer releases.
     * @param onBufferReleased Callback function taking the generation ID as an argument.
     */
    void setCallback(std::function<void(uint32_t)> onBufferReleased);

    /**
     * Get the producer-side Surface object.
     * @return Strong pointer to the Surface to be set as output on the Codec2 component.
     */
    sp<Surface> getSurface() const;

    /**
     * Get the generation ID of the surface.
     * @return Generation identifier used in setOutputSurface configuration.
     */
    uint32_t getGeneration() const;

private:
    HeadlessSurface();
    void init();

    class FrameListener : public ConsumerBase::FrameAvailableListener {
    public:
        explicit FrameListener(std::weak_ptr<HeadlessSurface> parent);
        virtual ~FrameListener() = default;

        virtual void onFrameAvailable(const BufferItem& item) override;
    private:
        std::weak_ptr<HeadlessSurface> mParent;
    };

    sp<Surface> mSurface;
    sp<BufferItemConsumer> mBufferConsumer;
    sp<SurfaceListener> mSurfaceListener;
    sp<FrameListener> mFrameListener;
    std::function<void(uint32_t)> mOnBufferReleased;
    const uint32_t mGeneration;
};

} // namespace android

#endif // HEADLESS_SURFACE_H
