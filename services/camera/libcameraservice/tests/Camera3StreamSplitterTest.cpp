/*
 * Copyright (C) 2024 The Android Open Source Project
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

#define LOG_TAG "Camera3StreamSplitterTest"
// #define LOG_NDEBUG 0

#include <android/hardware_buffer.h>
#include <com_android_graphics_libgui_flags.h>
#include <com_android_internal_camera_flags.h>
#include <gui/BufferItemConsumer.h>
#include <gui/IGraphicBufferConsumer.h>
#include <gui/Surface.h>
#include <ui/Fence.h>
#include <ui/GraphicBuffer.h>
#include <ui/GraphicBufferAllocator.h>
#include <ui/PixelFormat.h>

#include <system/window.h>
#include <vndk/window.h>

#include <gtest/gtest.h>

#include "../device3/Camera3StreamSplitter.h"

using namespace android;

namespace {

uint64_t kConsumerUsage = AHARDWAREBUFFER_USAGE_CAMERA_READ;
uint64_t kProducerUsage = AHARDWAREBUFFER_USAGE_CAMERA_READ;
size_t kHalMaxBuffers = 3;
uint32_t kWidth = 640;
uint32_t kHeight = 480;
PixelFormat kFormat = HAL_PIXEL_FORMAT_YCBCR_420_888;
int64_t kDynamicRangeProfile = 0;

std::tuple<sp<BufferItemConsumer>, sp<Surface>> createConsumerAndSurface() {
    return BufferItemConsumer::create(kConsumerUsage);
}

class Camera3StreamSplitterTest : public testing::Test {
  public:
    void SetUp() override {
        mSplitter = sp<Camera3StreamSplitter>::make();
    }

  protected:
    sp<Camera3StreamSplitter> mSplitter;
};

class TestSurfaceListener : public SurfaceListener {
  public:
    virtual void onBufferReleased() override { mNumBuffersReleased++; }
    virtual bool needsReleaseNotify() { return true; }
    virtual void onBufferDetached(uint64_t) override {}
    virtual void onBuffersDiscarded(const std::vector<sp<GraphicBuffer>>&,
                                    const std::vector<uint64_t>&) override {};

    uint32_t mNumBuffersReleased = 0;
};

class TestConsumerListener : public BufferItemConsumer::FrameAvailableListener {
  public:
    TestConsumerListener(const wp<BufferItemConsumer>& consumer) : mConsumer(consumer) {}

    virtual void onFrameAvailable(const BufferItem&) {
        sp<BufferItemConsumer> consumer = mConsumer.promote();
        EXPECT_NE(nullptr, consumer);

        BufferItem item;
        EXPECT_EQ(OK, consumer->acquireBuffer(&item, 0));
        mNumBuffersAcquired++;
        EXPECT_EQ(OK, consumer->releaseBuffer(item, Fence::NO_FENCE));
    }
    virtual void onFrameReplaced(const BufferItem&) {}
    virtual void onFrameDequeued(const uint64_t) {}
    virtual void onFrameCancelled(const uint64_t) {}
    virtual void onFrameDetached(const uint64_t) {}

    wp<BufferItemConsumer> mConsumer;
    uint32_t mNumBuffersAcquired = 0;
};

class TestConsumerListenerWithReleaseControl : public BufferItemConsumer::FrameAvailableListener {
  public:
    TestConsumerListenerWithReleaseControl(const wp<BufferItemConsumer>& consumer)
            : mConsumer(consumer)  {}

    virtual void onFrameAvailable(const BufferItem&) override {
        sp<BufferItemConsumer> consumer = mConsumer.promote();
        EXPECT_NE(nullptr, consumer);
        mNumBuffersNotified++;
    }

    void releaseOneBuffer() {
        sp<BufferItemConsumer> consumer = mConsumer.promote();
        BufferItem item;
        EXPECT_EQ(OK, consumer->acquireBuffer(&item, 0));
        EXPECT_EQ(OK, consumer->releaseBuffer(item, Fence::NO_FENCE));
    }

    virtual void onFrameReplaced(const BufferItem&) override {}
    virtual void onFrameDequeued(const uint64_t) override {}
    virtual void onFrameCancelled(const uint64_t) override {}
    virtual void onFrameDetached(const uint64_t) override {}

    wp<BufferItemConsumer> mConsumer;
    uint32_t mNumBuffersNotified = 0;
};

}  // namespace

TEST_F(Camera3StreamSplitterTest, WithoutSurfaces_NoBuffersConsumed) {
    sp<Surface> consumer;
    EXPECT_EQ(OK, mSplitter->connect({}, kConsumerUsage, kProducerUsage, kHalMaxBuffers, kWidth,
                                     kHeight, kFormat, &consumer, kDynamicRangeProfile));

    sp<TestSurfaceListener> surfaceListener = sp<TestSurfaceListener>::make();
    EXPECT_EQ(OK, consumer->connect(NATIVE_WINDOW_API_CAMERA, surfaceListener, false));

    sp<GraphicBuffer> buffer = new GraphicBuffer(kWidth, kHeight, kFormat, kProducerUsage);
    EXPECT_EQ(OK, consumer->attachBuffer(buffer->getNativeBuffer()));
    // TODO: Do this with the surface itself once the API is available.
    EXPECT_EQ(OK,
              ANativeWindow_queueBuffer(consumer.get(), buffer->getNativeBuffer(), /*fenceFd*/ -1));

    EXPECT_EQ(0u, surfaceListener->mNumBuffersReleased);
}

TEST_F(Camera3StreamSplitterTest, TestProcessSingleBuffer) {
    //
    // Set up output consumers:
    //
    constexpr auto kSurfaceId1 = 1;
    auto [bufferItemConsumer1, surface1] = createConsumerAndSurface();
    sp<TestConsumerListener> consumerListener1 =
            sp<TestConsumerListener>::make(bufferItemConsumer1);
    bufferItemConsumer1->setFrameAvailableListener(consumerListener1);

    constexpr auto kSurfaceId2 = 2;
    auto [bufferItemConsumer2, surface2] = createConsumerAndSurface();
    sp<TestConsumerListener> consumerListener2 =
            sp<TestConsumerListener>::make(bufferItemConsumer2);
    bufferItemConsumer2->setFrameAvailableListener(consumerListener2);

    //
    // Connect it to the splitter, get the input surface, and set it up:
    //
    sp<Surface> inputSurface;
    EXPECT_EQ(OK, mSplitter->connect({{kSurfaceId1, surface1}, {kSurfaceId2, surface2}},
                                     kConsumerUsage, kProducerUsage, kHalMaxBuffers, kWidth,
                                     kHeight, kFormat, &inputSurface, kDynamicRangeProfile));
    sp<TestSurfaceListener> surfaceListener = sp<TestSurfaceListener>::make();
    EXPECT_EQ(OK, inputSurface->connect(NATIVE_WINDOW_API_CAMERA, surfaceListener, false));
    EXPECT_EQ(OK, inputSurface->allowAllocation(false));

    //
    // Create a buffer to use:
    //
    sp<GraphicBuffer> singleBuffer = new GraphicBuffer(kWidth, kHeight, kFormat, kProducerUsage);
    EXPECT_NE(nullptr, singleBuffer);
    mSplitter->attachBufferToOutputs(singleBuffer->getNativeBuffer(), {kSurfaceId1, kSurfaceId2});

    //
    // Verify that when we attach the buffer, it's processed appropriately:
    //
    EXPECT_EQ(OK, inputSurface->attachBuffer(singleBuffer->getNativeBuffer()));
    EXPECT_EQ(OK, mSplitter->getOnFrameAvailableResult());
    // TODO: Do this with the surface itself once the API is available.
    EXPECT_EQ(OK, ANativeWindow_queueBuffer(inputSurface.get(), singleBuffer->getNativeBuffer(),
                                            /*fenceFd*/ -1));

    EXPECT_EQ(1u, consumerListener1->mNumBuffersAcquired);
    EXPECT_EQ(1u, consumerListener2->mNumBuffersAcquired);
    EXPECT_EQ(1u, surfaceListener->mNumBuffersReleased);
}

TEST_F(Camera3StreamSplitterTest, AddingSameBufferManyTimes) {
    //
    // Set up output consumers:
    //
    constexpr auto kSurfaceId1 = 1;
    auto [bufferItemConsumer1, surface1] = createConsumerAndSurface();
    sp<TestConsumerListener> consumerListener1 =
            sp<TestConsumerListener>::make(bufferItemConsumer1);
    bufferItemConsumer1->setFrameAvailableListener(consumerListener1);

    constexpr auto kSurfaceId2 = 2;
    auto [bufferItemConsumer2, surface2] = createConsumerAndSurface();
    sp<TestConsumerListener> consumerListener2 =
            sp<TestConsumerListener>::make(bufferItemConsumer2);
    bufferItemConsumer2->setFrameAvailableListener(consumerListener2);

    //
    // Connect it to the splitter, get the input surface, and set it up:
    //
    sp<Surface> inputSurface;
    EXPECT_EQ(OK, mSplitter->connect({{kSurfaceId1, surface1}, {kSurfaceId2, surface2}},
                                     kConsumerUsage, kProducerUsage, kHalMaxBuffers, kWidth,
                                     kHeight, kFormat, &inputSurface, kDynamicRangeProfile));
    sp<TestSurfaceListener> surfaceListener = sp<TestSurfaceListener>::make();
    EXPECT_EQ(OK, inputSurface->connect(NATIVE_WINDOW_API_CAMERA, surfaceListener, false));
    // TODO: Do this with the surface itself once the API is available.
    EXPECT_EQ(OK, inputSurface->allowAllocation(false));

    //
    // Create a buffer to use:
    //
    sp<GraphicBuffer> singleBuffer = new GraphicBuffer(kWidth, kHeight, kFormat, kProducerUsage);
    EXPECT_NE(nullptr, singleBuffer);

    //
    // When we attach the same buffer multiple times, it shouldn't be attached if it had been
    // already.
    //
    for (int i = 0; i < 1000; i++) {
        EXPECT_EQ(OK, mSplitter->attachBufferToOutputs(singleBuffer->getNativeBuffer(),
                                                       {kSurfaceId1, kSurfaceId2}));
    }
}

TEST_F(Camera3StreamSplitterTest, AttachBuffer_OneSurfaceFails_OtherSucceeds) {
    //
    // Set up output consumers:
    //
    constexpr auto kSurfaceId1 = 1;
    auto [bufferItemConsumer1, surface1] = createConsumerAndSurface();
    sp<TestConsumerListener> consumerListener1 =
            sp<TestConsumerListener>::make(bufferItemConsumer1);
    bufferItemConsumer1->setFrameAvailableListener(consumerListener1);

    constexpr auto kSurfaceId2 = 2;
    auto [bufferItemConsumer2, surface2] = createConsumerAndSurface();
    sp<TestConsumerListener> consumerListener2 =
            sp<TestConsumerListener>::make(bufferItemConsumer2);
    bufferItemConsumer2->setFrameAvailableListener(consumerListener2);

    //
    // Connect it to the splitter, get the input surface, and set it up:
    //
    sp<Surface> inputSurface;
    EXPECT_EQ(OK, mSplitter->connect({{kSurfaceId1, surface1}, {kSurfaceId2, surface2}},
                                     kConsumerUsage, kProducerUsage, kHalMaxBuffers, kWidth,
                                     kHeight, kFormat, &inputSurface, kDynamicRangeProfile));
    sp<TestSurfaceListener> surfaceListener = sp<TestSurfaceListener>::make();
    EXPECT_EQ(OK, inputSurface->connect(NATIVE_WINDOW_API_CAMERA, surfaceListener, false));
    EXPECT_EQ(OK, inputSurface->allowAllocation(false));

    // Abandon consumer 1 to simulate a faulty client. Its attachBuffer will fail.
    bufferItemConsumer1->abandon();

    //
    // Create a buffer to use:
    //
    sp<GraphicBuffer> singleBuffer = new GraphicBuffer(kWidth, kHeight, kFormat, kProducerUsage);
    EXPECT_NE(nullptr, singleBuffer);

    // Attach buffer to outputs. It should succeed because surface 2 is still healthy.
    EXPECT_EQ(OK, mSplitter->attachBufferToOutputs(singleBuffer->getNativeBuffer(),
                                                   {kSurfaceId1, kSurfaceId2}));

    //
    // Verify that when we attach the buffer, it's processed appropriately:
    //
    EXPECT_EQ(OK, inputSurface->attachBuffer(singleBuffer->getNativeBuffer()));
    EXPECT_EQ(OK, mSplitter->getOnFrameAvailableResult());
    EXPECT_EQ(OK, ANativeWindow_queueBuffer(inputSurface.get(), singleBuffer->getNativeBuffer(),
                                            /*fenceFd*/ -1));

    // Consumer 1 is abandoned, so it shouldn't receive the buffer.
    EXPECT_EQ(0u, consumerListener1->mNumBuffersAcquired);
    // Consumer 2 should receive the buffer.
    EXPECT_EQ(1u, consumerListener2->mNumBuffersAcquired);
    // The buffer should be released back to the input surface.
    EXPECT_EQ(1u, surfaceListener->mNumBuffersReleased);
}

TEST_F(Camera3StreamSplitterTest, AttachBuffer_AllSurfacesFail) {
    //
    // Set up output consumers:
    //
    constexpr auto kSurfaceId1 = 1;
    auto [bufferItemConsumer1, surface1] = createConsumerAndSurface();
    sp<TestConsumerListener> consumerListener1 =
            sp<TestConsumerListener>::make(bufferItemConsumer1);
    bufferItemConsumer1->setFrameAvailableListener(consumerListener1);

    constexpr auto kSurfaceId2 = 2;
    auto [bufferItemConsumer2, surface2] = createConsumerAndSurface();
    sp<TestConsumerListener> consumerListener2 =
            sp<TestConsumerListener>::make(bufferItemConsumer2);
    bufferItemConsumer2->setFrameAvailableListener(consumerListener2);

    //
    // Connect it to the splitter, get the input surface, and set it up:
    //
    sp<Surface> inputSurface;
    EXPECT_EQ(OK, mSplitter->connect({{kSurfaceId1, surface1}, {kSurfaceId2, surface2}},
                                     kConsumerUsage, kProducerUsage, kHalMaxBuffers, kWidth,
                                     kHeight, kFormat, &inputSurface, kDynamicRangeProfile));
    sp<TestSurfaceListener> surfaceListener = sp<TestSurfaceListener>::make();
    EXPECT_EQ(OK, inputSurface->connect(NATIVE_WINDOW_API_CAMERA, surfaceListener, false));
    EXPECT_EQ(OK, inputSurface->allowAllocation(false));

    // Abandon both consumers to simulate faulty clients.
    bufferItemConsumer1->abandon();
    bufferItemConsumer2->abandon();

    //
    // Create a buffer to use:
    //
    sp<GraphicBuffer> singleBuffer = new GraphicBuffer(kWidth, kHeight, kFormat, kProducerUsage);
    EXPECT_NE(nullptr, singleBuffer);

    // Attach buffer to outputs. It should fail because both surfaces are faulty.
    EXPECT_NE(OK, mSplitter->attachBufferToOutputs(singleBuffer->getNativeBuffer(),
                                                   {kSurfaceId1, kSurfaceId2}));
}

TEST_F(Camera3StreamSplitterTest, TestPartialAttachFailure) {
    // Set up output consumers:
    constexpr auto kSurfaceId1 = 1;
    auto [bufferItemConsumer1, surface1] = createConsumerAndSurface();
    sp<TestConsumerListener> consumerListener1 =
            sp<TestConsumerListener>::make(bufferItemConsumer1);
    bufferItemConsumer1->setFrameAvailableListener(consumerListener1);

    constexpr auto kSurfaceId2 = 2;
    auto [bufferItemConsumer2, surface2] = createConsumerAndSurface();
    sp<TestConsumerListener> consumerListener2 =
            sp<TestConsumerListener>::make(bufferItemConsumer2);
    bufferItemConsumer2->setFrameAvailableListener(consumerListener2);

    // Connect it to the splitter, get the input surface, and set it up:
    sp<Surface> inputSurface;
    EXPECT_EQ(OK, mSplitter->connect({{kSurfaceId1, surface1}, {kSurfaceId2, surface2}},
                                     kConsumerUsage, kProducerUsage, kHalMaxBuffers, kWidth,
                                     kHeight, kFormat, &inputSurface, kDynamicRangeProfile));
    sp<TestSurfaceListener> surfaceListener = sp<TestSurfaceListener>::make();
    EXPECT_EQ(OK, inputSurface->connect(NATIVE_WINDOW_API_CAMERA, surfaceListener, false));
    EXPECT_EQ(OK, inputSurface->allowAllocation(false));

    // Abandon consumer 2 to simulate a faulty client
    bufferItemConsumer2->abandon();

    // Create a buffer to use:
    sp<GraphicBuffer> singleBuffer = new GraphicBuffer(kWidth, kHeight, kFormat, kProducerUsage);
    EXPECT_NE(nullptr, singleBuffer);

    // Attach buffer. It should succeed because surface1 is still healthy.
    EXPECT_EQ(OK, mSplitter->attachBufferToOutputs(singleBuffer->getNativeBuffer(),
                                                   {kSurfaceId1, kSurfaceId2}));

    // Verify that when we queue the buffer, it's processed appropriately by the healthy client:
    EXPECT_EQ(OK, inputSurface->attachBuffer(singleBuffer->getNativeBuffer()));
    EXPECT_EQ(OK, ANativeWindow_queueBuffer(inputSurface.get(), singleBuffer->getNativeBuffer(),
                                            /*fenceFd*/ -1));

    EXPECT_EQ(1u, consumerListener1->mNumBuffersAcquired);
    EXPECT_EQ(0u, consumerListener2->mNumBuffersAcquired);
    EXPECT_EQ(1u, surfaceListener->mNumBuffersReleased);
}

TEST_F(Camera3StreamSplitterTest, TestTotalAttachFailure) {
    // Set up output consumers:
    constexpr auto kSurfaceId1 = 1;
    auto [bufferItemConsumer1, surface1] = createConsumerAndSurface();
    sp<TestConsumerListener> consumerListener1 =
            sp<TestConsumerListener>::make(bufferItemConsumer1);
    bufferItemConsumer1->setFrameAvailableListener(consumerListener1);

    constexpr auto kSurfaceId2 = 2;
    auto [bufferItemConsumer2, surface2] = createConsumerAndSurface();
    sp<TestConsumerListener> consumerListener2 =
            sp<TestConsumerListener>::make(bufferItemConsumer2);
    bufferItemConsumer2->setFrameAvailableListener(consumerListener2);

    // Connect it to the splitter, get the input surface, and set it up:
    sp<Surface> inputSurface;
    EXPECT_EQ(OK, mSplitter->connect({{kSurfaceId1, surface1}, {kSurfaceId2, surface2}},
                                     kConsumerUsage, kProducerUsage, kHalMaxBuffers, kWidth,
                                     kHeight, kFormat, &inputSurface, kDynamicRangeProfile));
    sp<TestSurfaceListener> surfaceListener = sp<TestSurfaceListener>::make();
    EXPECT_EQ(OK, inputSurface->connect(NATIVE_WINDOW_API_CAMERA, surfaceListener, false));
    EXPECT_EQ(OK, inputSurface->allowAllocation(false));

    // Abandon both consumers to simulate faulty clients
    bufferItemConsumer1->abandon();
    bufferItemConsumer2->abandon();

    // Create a buffer to use:
    sp<GraphicBuffer> singleBuffer = new GraphicBuffer(kWidth, kHeight, kFormat, kProducerUsage);
    EXPECT_NE(nullptr, singleBuffer);

    // Attach buffer. It should fail because both surfaces are faulty.
    EXPECT_NE(OK, mSplitter->attachBufferToOutputs(singleBuffer->getNativeBuffer(),
                                                   {kSurfaceId1, kSurfaceId2}));
}

TEST_F(Camera3StreamSplitterTest, TestReturnUntrackedBuffer) {
    constexpr auto kSurfaceId1 = 1;
    auto [bufferItemConsumer1, surface1] = createConsumerAndSurface();
    sp<TestConsumerListener> consumerListener1 =
            sp<TestConsumerListener>::make(bufferItemConsumer1);
    bufferItemConsumer1->setFrameAvailableListener(consumerListener1);

    sp<Surface> inputSurface;
    EXPECT_EQ(OK, mSplitter->connect({{kSurfaceId1, surface1}},
                                     kConsumerUsage, kProducerUsage, kHalMaxBuffers, kWidth,
                                     kHeight, kFormat, &inputSurface, kDynamicRangeProfile));

    // Create a buffer
    sp<GraphicBuffer> singleBuffer = new GraphicBuffer(kWidth, kHeight, kFormat, kProducerUsage);
    EXPECT_NE(nullptr, singleBuffer);

    // Queue buffer directly to the output surface to bypass splitter tracking
    EXPECT_EQ(OK, surface1->attachBuffer(singleBuffer->getNativeBuffer()));
    EXPECT_EQ(OK, ANativeWindow_queueBuffer(surface1.get(), singleBuffer->getNativeBuffer(), -1));

    // The consumer listener will acquire and release the buffer.
    // When released, the splitter's onBufferReleasedByOutput will be called.
    // It should handle the untracked buffer gracefully without crashing.
    EXPECT_EQ(1u, consumerListener1->mNumBuffersAcquired);
}

TEST_F(Camera3StreamSplitterTest, MaxAcquiredBuffers_PauseAndResume) {
    constexpr auto kSurfaceId1 = 1;
    auto [bufferItemConsumer1, surface1] = BufferItemConsumer::create(kConsumerUsage);
    sp<TestConsumerListenerWithReleaseControl> consumerListener1 =
            sp<TestConsumerListenerWithReleaseControl>::make(bufferItemConsumer1);
    bufferItemConsumer1->setFrameAvailableListener(consumerListener1);

    constexpr size_t kTestHalMaxBuffers = 1;
    sp<Surface> inputSurface;
    EXPECT_EQ(OK, mSplitter->connect({{kSurfaceId1, surface1}},
                                     kConsumerUsage, kProducerUsage, kTestHalMaxBuffers, kWidth,
                                     kHeight, kFormat, &inputSurface, kDynamicRangeProfile));
    sp<TestSurfaceListener> surfaceListener = sp<TestSurfaceListener>::make();
    EXPECT_EQ(OK, inputSurface->connect(NATIVE_WINDOW_API_CAMERA, surfaceListener, false));
    EXPECT_EQ(OK, inputSurface->allowAllocation(false));

    sp<GraphicBuffer> buffer1 = new GraphicBuffer(kWidth, kHeight, kFormat, kProducerUsage);
    sp<GraphicBuffer> buffer2 = new GraphicBuffer(kWidth, kHeight, kFormat, kProducerUsage);
    sp<GraphicBuffer> buffer3 = new GraphicBuffer(kWidth, kHeight, kFormat, kProducerUsage);
    sp<GraphicBuffer> buffer4 = new GraphicBuffer(kWidth, kHeight, kFormat, kProducerUsage);
    EXPECT_NE(nullptr, buffer1);
    EXPECT_NE(nullptr, buffer2);
    EXPECT_NE(nullptr, buffer3);
    EXPECT_NE(nullptr, buffer4);

    EXPECT_EQ(OK, mSplitter->attachBufferToOutputs(buffer1->getNativeBuffer(), {kSurfaceId1}));
    EXPECT_EQ(OK, mSplitter->attachBufferToOutputs(buffer2->getNativeBuffer(), {kSurfaceId1}));
    EXPECT_EQ(OK, mSplitter->attachBufferToOutputs(buffer3->getNativeBuffer(), {kSurfaceId1}));
    EXPECT_EQ(OK, mSplitter->attachBufferToOutputs(buffer4->getNativeBuffer(), {kSurfaceId1}));

    // Queue 1st buffer - succeeds
    EXPECT_EQ(OK, inputSurface->attachBuffer(buffer1->getNativeBuffer()));
    EXPECT_EQ(OK, ANativeWindow_queueBuffer(inputSurface.get(), buffer1->getNativeBuffer(), -1));
    EXPECT_EQ(1u, consumerListener1->mNumBuffersNotified);
    EXPECT_EQ(OK, mSplitter->getOnFrameAvailableResult());

    // Queue 2nd buffer - succeeds
    EXPECT_EQ(OK, inputSurface->attachBuffer(buffer2->getNativeBuffer()));
    EXPECT_EQ(OK, ANativeWindow_queueBuffer(inputSurface.get(), buffer2->getNativeBuffer(), -1));
    EXPECT_EQ(2u, consumerListener1->mNumBuffersNotified);
    EXPECT_EQ(OK, mSplitter->getOnFrameAvailableResult());

    // Queue 3nd buffer - succeeds (reaches max acquired buffers)
    EXPECT_EQ(OK, inputSurface->attachBuffer(buffer3->getNativeBuffer()));
    EXPECT_EQ(OK, ANativeWindow_queueBuffer(inputSurface.get(), buffer3->getNativeBuffer(), -1));
    EXPECT_EQ(3u, consumerListener1->mNumBuffersNotified);
    EXPECT_EQ(OK, mSplitter->getOnFrameAvailableResult());

    // Queue 4nd buffer - fails with BAD_INDEX since input surface can no longer acquire buffers
    EXPECT_EQ(OK, inputSurface->attachBuffer(buffer4->getNativeBuffer()));
    EXPECT_EQ(OK, ANativeWindow_queueBuffer(inputSurface.get(), buffer4->getNativeBuffer(), -1));
    EXPECT_EQ(3u, consumerListener1->mNumBuffersNotified);
    EXPECT_EQ(BAD_INDEX, mSplitter->getOnFrameAvailableResult());

    // Release one buffer from output consumer
    consumerListener1->releaseOneBuffer();

    // Releasing a buffer restores mOnFrameAvailableRes from BAD_INDEX (resuming flow)
    EXPECT_EQ(INVALID_OPERATION, mSplitter->getOnFrameAvailableResult());

    // Release remaining buffers
    consumerListener1->releaseOneBuffer();
    consumerListener1->releaseOneBuffer();
}

TEST_F(Camera3StreamSplitterTest, UnacquiredBufferRelease_IgnoredSafely) {
    constexpr auto kSurfaceId1 = 1;
    auto [bufferItemConsumer1, surface1] = createConsumerAndSurface();
    sp<TestConsumerListener> consumerListener1 =
            sp<TestConsumerListener>::make(bufferItemConsumer1);
    bufferItemConsumer1->setFrameAvailableListener(consumerListener1);

    sp<Surface> inputSurface;
    EXPECT_EQ(OK, mSplitter->connect({{kSurfaceId1, surface1}},
                                     kConsumerUsage, kProducerUsage, kHalMaxBuffers, kWidth,
                                     kHeight, kFormat, &inputSurface, kDynamicRangeProfile));

    sp<GraphicBuffer> singleBuffer = new GraphicBuffer(kWidth, kHeight, kFormat, kProducerUsage);
    EXPECT_NE(nullptr, singleBuffer);

    // Attach buffer to outputs (creates BufferTracker in mBuffers), but DO NOT queue/acquire it
    // from inputSurface
    EXPECT_EQ(OK, mSplitter->attachBufferToOutputs(singleBuffer->getNativeBuffer(), {kSurfaceId1}));

    // Directly queue and release buffer on surface1 without passing through mSplitter's input
    // consumer
    EXPECT_EQ(OK, surface1->attachBuffer(singleBuffer->getNativeBuffer()));
    EXPECT_EQ(OK, ANativeWindow_queueBuffer(surface1.get(), singleBuffer->getNativeBuffer(), -1));

    // Consumer listener acquires and releases the buffer.
    // When released by consumerListener1, mSplitter's onBufferReleasedByOutput is triggered.
    // Since tracker->isAcquired() is false, decrementBufRefCountLocked skips releasing it from
    // inputConsumer.
    EXPECT_EQ(1u, consumerListener1->mNumBuffersAcquired);
}

