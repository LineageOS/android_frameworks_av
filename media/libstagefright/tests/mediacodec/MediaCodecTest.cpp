/*
 * Copyright (C) 2020 The Android Open Source Project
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

#include <media/MediaCodecBuffer.h>
#include <media/stagefright/foundation/ABuffer.h>

#include "MediaCodecTestCommon.h"

using namespace android;
using ::testing::_;
TEST(MediaCodecTest, ReclaimReleaseRace) {
    // Test scenario:
    //
    // 1) ResourceManager thread calls reclaim(), message posted to
    //    MediaCodec looper thread.
    // 2) MediaCodec looper thread calls initiateShutdown(), shutdown being
    //    handled at the component thread.
    // 3) Client thread calls release(), message posted to & handle at
    //    MediaCodec looper thread.
    // 4) MediaCodec looper thread may call initiateShutdown().
    // 5) initiateShutdown() from 2) is handled at onReleaseComplete() event
    //    posted to MediaCodec looper thread.
    // 6) If called, initiateShutdown() from 4) is handled and
    //    onReleaseComplete() event posted to MediaCodec looper thread.

    static const AString kCodecName{"test.codec"};
    static const AString kCodecOwner{"nobody"};
    static const AString kMediaType{"video/x-test"};

    enum {
        kInit,
        kShutdownFromReclaimReceived,
        kReleaseCalled,
    };
    Counter counter{kInit};
    sp<MockCodec> mockCodec;
    std::function<sp<CodecBase>(const AString &name, const char *owner)> getCodecBase =
        [&mockCodec, &counter](const AString &, const char *) {
            mockCodec = new MockCodec([](const std::shared_ptr<MockBufferChannel> &) {
                // No mock setup, as we don't expect any buffer operations
                // in this scenario.
            });
            ON_CALL(*mockCodec, initiateAllocateComponent(_))
                .WillByDefault([mockCodec](const sp<AMessage> &) {
                    mockCodec->callback()->onComponentAllocated(kCodecName.c_str(), nullptr);
                });
            ON_CALL(*mockCodec, initiateShutdown(_))
                .WillByDefault([mockCodec, &counter](bool) {
                    int32_t stage = counter.wait(kInit, kReleaseCalled);
                    if (stage == kInit) {
                        // Mark that 2) happened, so test can proceed to 3)
                        counter.advance();
                    } else if (stage == kReleaseCalled) {
                        // Handle 6)
                        mockCodec->callback()->onReleaseCompleted();
                    }
                });
            return mockCodec;
        };

    sp<ALooper> looper{new ALooper};
    sp<MediaCodec> codec = SetupMediaCodec(
            kCodecOwner, kCodecName, kMediaType, looper, getCodecBase);
    ASSERT_NE(nullptr, codec) << "Codec must not be null";
    ASSERT_NE(nullptr, mockCodec) << "MockCodec must not be null";
    std::promise<void> reclaimCompleted;
    std::promise<void> releaseCompleted;
    Counter threadExitCounter;
    std::thread([codec, &reclaimCompleted]{
        // Simulate ResourceManager thread. Proceed with 1)
        MediaTestHelper::Reclaim(codec, true /* force */);
        reclaimCompleted.set_value();
    }).detach();
    std::thread([codec, &counter, &releaseCompleted]{
        // Simulate client thread. Wait until 2) is complete
        (void)counter.wait(kShutdownFromReclaimReceived);
        // Proceed to 3), and mark that 5) is ready to happen.
        // NOTE: it's difficult to pinpoint when 4) happens, so we will sleep
        //       to meet the timing.
        counter.advance();
        codec->release();
        releaseCompleted.set_value();
    }).detach();
    std::thread([mockCodec, &counter]{
        // Simulate component thread. Wait until 3) is complete
        (void)counter.wait(kReleaseCalled);
        // We want 4) to complete before moving forward, but it is hard to
        // wait for this exact event. Just sleep so that the other thread can
        // proceed and complete 4).
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        // Proceed to 5).
        mockCodec->callback()->onReleaseCompleted();
    }).detach();
    EXPECT_EQ(
            std::future_status::ready,
            reclaimCompleted.get_future().wait_for(std::chrono::seconds(5)))
        << "reclaim timed out";
    EXPECT_EQ(
            std::future_status::ready,
            releaseCompleted.get_future().wait_for(std::chrono::seconds(5)))
        << "release timed out";
    looper->stop();
}

TEST(MediaCodecTest, ErrorWhileStopping) {
    // Test scenario:
    //
    // 1) Client thread calls stop(); MediaCodec looper thread calls
    //    initiateShutdown(); shutdown is being handled at the component thread.
    // 2) Error occurred, but the shutdown operation is still being done.
    // 3) Another error occurred during the shutdown operation.
    // 4) MediaCodec looper thread handles the error.
    // 5) Client releases the codec upon the error; previous shutdown is still
    //    going on.
    // 6) Component thread completes shutdown and posts onStopCompleted();
    //    Shutdown from release also completes.

    static const AString kCodecName{"test.codec"};
    static const AString kCodecOwner{"nobody"};
    static const AString kMediaType{"video/x-test"};

    sp<MockCodec> mockCodec;
    std::function<sp<CodecBase>(const AString &name, const char *owner)> getCodecBase =
        [&mockCodec](const AString &, const char *) {
            mockCodec = new MockCodec([](const std::shared_ptr<MockBufferChannel> &) {
                // No mock setup, as we don't expect any buffer operations
                // in this scenario.
            });
            ON_CALL(*mockCodec, initiateAllocateComponent(_))
                .WillByDefault([mockCodec](const sp<AMessage> &) {
                    mockCodec->callback()->onComponentAllocated(kCodecName.c_str(), nullptr);
                });
            ON_CALL(*mockCodec, initiateConfigureComponent(_))
                .WillByDefault([mockCodec](const sp<AMessage> &msg) {
                    mockCodec->callback()->onComponentConfigured(
                            msg->dup(), msg->dup());
                });
            ON_CALL(*mockCodec, initiateStart())
                .WillByDefault([mockCodec]() {
                    mockCodec->callback()->onStartCompleted();
                });
            ON_CALL(*mockCodec, initiateShutdown(true))
                .WillByDefault([mockCodec](bool) {
                    // 2)
                    mockCodec->callback()->onError(UNKNOWN_ERROR, ACTION_CODE_FATAL);
                    // 3)
                    mockCodec->callback()->onError(UNKNOWN_ERROR, ACTION_CODE_FATAL);
                });
            ON_CALL(*mockCodec, initiateShutdown(false))
                .WillByDefault([mockCodec](bool) {
                    // Previous stop finished now.
                    mockCodec->callback()->onStopCompleted();
                    // Release also finished.
                    mockCodec->callback()->onReleaseCompleted();
                });
            return mockCodec;
        };

    sp<ALooper> looper{new ALooper};
    sp<MediaCodec> codec = SetupMediaCodec(
            kCodecOwner, kCodecName, kMediaType, looper, getCodecBase);
    ASSERT_NE(nullptr, codec) << "Codec must not be null";
    ASSERT_NE(nullptr, mockCodec) << "MockCodec must not be null";

    codec->configure(new AMessage, nullptr, nullptr, 0);
    codec->start();
    // stop() will fail because of the error
    EXPECT_NE(OK, codec->stop());
    // sleep here so that the looper thread can handle all the errors.
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    // upon receiving the error, client tries to release the codec.
    codec->release();
    looper->stop();
}

TEST(MediaCodecTest, DeadWhileAsyncReleasing) {
    // Test scenario:
    //
    // 1) Client thread calls release(); MediaCodec looper thread calls
    //    initiateShutdown(); shutdown is being handled at the component thread.
    // 2) Codec service died during the shutdown operation.
    // 3) MediaCodec looper thread handles the death.

    static const AString kCodecName{"test.codec"};
    static const AString kCodecOwner{"nobody"};
    static const AString kMediaType{"video/x-test"};

    sp<MockCodec> mockCodec;
    std::function<sp<CodecBase>(const AString &name, const char *owner)> getCodecBase =
        [&mockCodec](const AString &, const char *) {
            mockCodec = new MockCodec([](const std::shared_ptr<MockBufferChannel> &) {
                // No mock setup, as we don't expect any buffer operations
                // in this scenario.
            });
            ON_CALL(*mockCodec, initiateAllocateComponent(_))
                .WillByDefault([mockCodec](const sp<AMessage> &) {
                    mockCodec->callback()->onComponentAllocated(kCodecName.c_str(), nullptr);
                });
            ON_CALL(*mockCodec, initiateShutdown(_))
                .WillByDefault([mockCodec](bool) {
                    // 2)
                    mockCodec->callback()->onError(DEAD_OBJECT, ACTION_CODE_FATAL);
                    // Codec service has died, no callback.
                });
            return mockCodec;
        };

    sp<ALooper> looper{new ALooper};
    sp<MediaCodec> codec = SetupMediaCodec(
            kCodecOwner, kCodecName, kMediaType, looper, getCodecBase);
    ASSERT_NE(nullptr, codec) << "Codec must not be null";
    ASSERT_NE(nullptr, mockCodec) << "MockCodec must not be null";

    codec->releaseAsync(new AMessage);
    // sleep here so that the looper thread can handle the error
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    looper->stop();
}

TEST(MediaCodecTest, DeadWhileStoppingError) {
    // Test scenario:
    //
    // 1) Client thread calls stop(); MediaCodec looper thread calls
    //    initiateShutdown(); shutdown is being handled at the component thread.
    // 2) An error occurs while handling initiateShutdown().
    // 3) MediaCodec looper thread handles the error.
    // 4) Codec service dies after the error is handled
    // 5) MediaCodec looper thread handles the death.

    static const AString kCodecName{"test.codec"};
    static const AString kCodecOwner{"nobody"};
    static const AString kMediaType{"video/x-test"};

    sp<MockCodec> mockCodec;
    std::function<sp<CodecBase>(const AString &name, const char *owner)> getCodecBase =
        [&mockCodec](const AString &, const char *) {
            mockCodec = new MockCodec([](const std::shared_ptr<MockBufferChannel> &) {
                // No mock setup, as we don't expect any buffer operations
                // in this scenario.
            });
            ON_CALL(*mockCodec, initiateAllocateComponent(_))
                .WillByDefault([mockCodec](const sp<AMessage> &) {
                    mockCodec->callback()->onComponentAllocated(kCodecName.c_str(), nullptr);
                });
            ON_CALL(*mockCodec, initiateShutdown(_))
                .WillByDefault([mockCodec](bool) {
                    // 2)
                    mockCodec->callback()->onError(UNKNOWN_ERROR, ACTION_CODE_FATAL);
                    // 4)
                    mockCodec->callback()->onError(DEAD_OBJECT, ACTION_CODE_FATAL);
                    // Codec service has died, no callback.
                });
            return mockCodec;
        };

    sp<ALooper> looper{new ALooper};
    sp<MediaCodec> codec = SetupMediaCodec(
            kCodecOwner, kCodecName, kMediaType, looper, getCodecBase);
    ASSERT_NE(nullptr, codec) << "Codec must not be null";
    ASSERT_NE(nullptr, mockCodec) << "MockCodec must not be null";

    codec->stop();
    // sleep here so that the looper thread can handle the error
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    looper->stop();
}

TEST(MediaCodecTest, VideoEncodedDurationOverflow) {
    static const AString kCodecName{"test.codec"};
    static const AString kCodecOwner{"nobody"};
    static const AString kMediaType{"video/x-test"};

    sp<MockCodec> mockCodec;
    std::function<sp<CodecBase>(const AString &name, const char *owner)> getCodecBase =
        [&mockCodec](const AString &, const char *) {
            mockCodec = new MockCodec([](const std::shared_ptr<MockBufferChannel> &) {});
            ON_CALL(*mockCodec, initiateAllocateComponent(_))
                .WillByDefault([mockCodec](const sp<AMessage> &) {
                    mockCodec->callback()->onComponentAllocated(kCodecName.c_str());
                });
            ON_CALL(*mockCodec, initiateConfigureComponent(_))
                .WillByDefault([mockCodec](const sp<AMessage> &msg) {
                    mockCodec->callback()->onComponentConfigured(msg->dup(), msg->dup());
                });
            ON_CALL(*mockCodec, initiateShutdown(_))
                .WillByDefault([mockCodec](bool) {
                    mockCodec->callback()->onReleaseCompleted();
                });
            return mockCodec;
        };

    sp<ALooper> looper{new ALooper};
    sp<MediaCodec> codec = SetupMediaCodec(
            kCodecOwner, kCodecName, kMediaType, looper, getCodecBase);
    ASSERT_NE(nullptr, codec) << "Codec must not be null";

    sp<AMessage> format = new AMessage;
    format->setString("mime", "video/x-test");
    format->setInt32("width", 1920);
    format->setInt32("height", 1080);
    codec->configure(format, nullptr, nullptr, MediaCodec::CONFIGURE_FLAG_ENCODE);

    // Force true arithmetic sub-overflow: (INT64_MAX - 100) - (INT64_MIN + 100) > INT64_MAX
    MediaTestHelper::SetEncodedPtsUs(codec, INT64_MIN + 100, INT64_MAX - 100);

    // Force negative lifetime calculation (1-hour margin for debugger pause immunity)
    MediaTestHelper::SetLifetimeStartNs(
            codec, systemTime(SYSTEM_TIME_MONOTONIC) + (3600LL * 1000000000LL));

    codec->release();
    looper->stop();
}

struct CallbackTestHandler : public AHandler {
    explicit CallbackTestHandler(std::function<void(const sp<AMessage> &)> cb)
        : mCb(std::move(cb)) {}

protected:
    void onMessageReceived(const sp<AMessage> &msg) override {
        if (mCb) {
            mCb(msg);
        }
    }

private:
    std::function<void(const sp<AMessage> &)> mCb;
};

TEST(MediaCodecTest, InputBufferAvailableWithCallback) {
    static const AString kCodecName{"test.codec"};
    static const AString kCodecOwner{"nobody"};
    static const AString kMediaType{"video/x-test"};

    sp<MockCodec> mockCodec;
    std::function<sp<CodecBase>(const AString &name, const char *owner)> getCodecBase =
            [&mockCodec](const AString &, const char *) {
                mockCodec = new MockCodec([](const std::shared_ptr<MockBufferChannel> &) {});
                ON_CALL(*mockCodec, initiateAllocateComponent(_))
                        .WillByDefault([mockCodec](const sp<AMessage> &) {
                            mockCodec->callback()->onComponentAllocated(kCodecName.c_str());
                        });
                ON_CALL(*mockCodec, initiateShutdown(_)).WillByDefault([mockCodec](bool) {
                    mockCodec->callback()->onReleaseCompleted();
                });
                return mockCodec;
            };

    sp<ALooper> looper{new ALooper};
    sp<MediaCodec> codec =
            SetupMediaCodec(kCodecOwner, kCodecName, kMediaType, looper, getCodecBase);
    ASSERT_NE(nullptr, codec) << "Codec must not be null";

    sp<ALooper> cbLooper{new ALooper};
    cbLooper->start();
    std::promise<int32_t> initialIndexPromise;
    std::promise<int32_t> lateIndexPromise;
    std::atomic<int32_t> callbackCount = 0;
    sp<CallbackTestHandler> cbHandler = new CallbackTestHandler(
            [&initialIndexPromise, &lateIndexPromise, &callbackCount](const sp<AMessage> &msg) {
                int32_t callbackID;
                if (msg->findInt32("callbackID", &callbackID) &&
                    callbackID == MediaCodec::CB_INPUT_AVAILABLE) {
                    int32_t index;
                    if (msg->findInt32("index", &index)) {
                        int32_t count = ++callbackCount;
                        if (count == 1) {
                            initialIndexPromise.set_value(index);
                        } else if (count == 2) {
                            lateIndexPromise.set_value(index);
                        }
                    }
                }
            });
    cbLooper->registerHandler(cbHandler);

    sp<AMessage> cb = new AMessage(0, cbHandler);
    codec->setCallback(cb);

    // 1) Verify normal buffer notification with callback succeeds
    sp<MediaCodecBuffer> buffer = new MediaCodecBuffer(new AMessage, new ABuffer(1024));
    buffer->meta()->setInt64("timeUs", 0);
    buffer->meta()->setInt32("flags", 0);
    // Push buffer at input buffer index 0
    MediaTestHelper::PushInputBuffer(codec, 0, buffer);

    MediaTestHelper::OnInputBufferAvailable(codec);

    std::future<int32_t> initialFuture = initialIndexPromise.get_future();
    ASSERT_EQ(std::future_status::ready, initialFuture.wait_for(std::chrono::seconds(1)));
    // Expect the received index in callback to match index 0 set earlier
    EXPECT_EQ(0, initialFuture.get());

    // 2) Release the codec, which clears mCallback (mCallback = nullptr)
    codec->release();

    // 3) Simulate in-flight buffer notification arriving after release.
    // Push buffer at input buffer index 1
    std::future<int32_t> lateFuture = lateIndexPromise.get_future();
    MediaTestHelper::PushInputBuffer(codec, 1, buffer);
    // Without the fix, this dereferences nullptr mCallback and crashes with SIGSEGV.
    MediaTestHelper::OnInputBufferAvailable(codec);

    // Ensure that no callback is received for this case as the codec is already reset/released
    EXPECT_EQ(std::future_status::timeout, lateFuture.wait_for(std::chrono::milliseconds(50)));
    EXPECT_EQ(1, callbackCount.load());

    cbLooper->stop();
    looper->stop();
}

TEST(MediaCodecTest, OutputBufferAvailableWithCallback) {
    static const AString kCodecName{"test.codec"};
    static const AString kCodecOwner{"nobody"};
    static const AString kMediaType{"video/x-test"};

    sp<MockCodec> mockCodec;
    std::function<sp<CodecBase>(const AString &name, const char *owner)> getCodecBase =
            [&mockCodec](const AString &, const char *) {
                mockCodec = new MockCodec([](const std::shared_ptr<MockBufferChannel> &) {});
                ON_CALL(*mockCodec, initiateAllocateComponent(_))
                        .WillByDefault([mockCodec](const sp<AMessage> &) {
                            mockCodec->callback()->onComponentAllocated(kCodecName.c_str());
                        });
                ON_CALL(*mockCodec, initiateShutdown(_)).WillByDefault([mockCodec](bool) {
                    mockCodec->callback()->onReleaseCompleted();
                });
                return mockCodec;
            };

    sp<ALooper> looper{new ALooper};
    sp<MediaCodec> codec =
            SetupMediaCodec(kCodecOwner, kCodecName, kMediaType, looper, getCodecBase);
    ASSERT_NE(nullptr, codec) << "Codec must not be null";

    sp<ALooper> cbLooper{new ALooper};
    cbLooper->start();
    std::promise<int32_t> initialIndexPromise;
    std::promise<int32_t> lateIndexPromise;
    std::atomic<int32_t> callbackCount = 0;
    sp<CallbackTestHandler> cbHandler = new CallbackTestHandler(
            [&initialIndexPromise, &lateIndexPromise, &callbackCount](const sp<AMessage> &msg) {
                int32_t callbackID;
                if (msg->findInt32("callbackID", &callbackID) &&
                    callbackID == MediaCodec::CB_OUTPUT_AVAILABLE) {
                    int32_t index;
                    if (msg->findInt32("index", &index)) {
                        int32_t count = ++callbackCount;
                        if (count == 1) {
                            initialIndexPromise.set_value(index);
                        } else if (count == 2) {
                            lateIndexPromise.set_value(index);
                        }
                    }
                }
            });
    cbLooper->registerHandler(cbHandler);

    sp<AMessage> cb = new AMessage(0, cbHandler);
    codec->setCallback(cb);

    // 1) Verify normal buffer notification with callback succeeds
    sp<MediaCodecBuffer> buffer = new MediaCodecBuffer(new AMessage, new ABuffer(1024));
    buffer->meta()->setInt64("timeUs", 0);
    buffer->meta()->setInt32("flags", 0);
    // Push buffer at output buffer index 0
    MediaTestHelper::PushOutputBuffer(codec, 0, buffer);

    MediaTestHelper::OnOutputBufferAvailable(codec);

    std::future<int32_t> initialFuture = initialIndexPromise.get_future();
    ASSERT_EQ(std::future_status::ready, initialFuture.wait_for(std::chrono::seconds(1)));
    // Expect the received index in callback to match index 0 set earlier
    EXPECT_EQ(0, initialFuture.get());

    // 2) Release the codec, which clears mCallback (mCallback = nullptr)
    codec->release();

    // 3) Simulate in-flight buffer notification arriving after release.
    // Push buffer at output buffer index 1
    std::future<int32_t> lateFuture = lateIndexPromise.get_future();
    MediaTestHelper::PushOutputBuffer(codec, 1, buffer);
    // Without the fix, this dereferences nullptr mCallback and crashes with SIGSEGV.
    MediaTestHelper::OnOutputBufferAvailable(codec);

    // Ensure that no callback is received for this case as the codec is already reset/released
    EXPECT_EQ(std::future_status::timeout, lateFuture.wait_for(std::chrono::milliseconds(50)));
    EXPECT_EQ(1, callbackCount.load());

    cbLooper->stop();
    looper->stop();
}
