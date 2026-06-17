/*
 * Copyright (C) 2015 The Android Open Source Project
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

//#define LOG_NDEBUG 0
#define LOG_TAG "FrameDropper_test"
#include <utils/Log.h>

#include <gtest/gtest.h>

#include <media/stagefright/bqhelper/FrameDropper.h>
#include <media/stagefright/foundation/ADebug.h>
#include <media/stagefright/bqhelper/GraphicBufferSource.h>
#include <media/stagefright/bqhelper/ComponentWrapper.h>
#include <gui/Surface.h>
#include <ui/GraphicBuffer.h>
#include <media/stagefright/foundation/ADebug.h>
#include <com_android_graphics_libgui_flags.h>

namespace android {

struct TestFrame {
  int64_t timeUs;
  bool shouldDrop;
};

static const TestFrame testFrames20Fps[] = {
    {1000000, false}, {1050000, false}, {1100000, false}, {1150000, false},
    {1200000, false}, {1250000, false}, {1300000, false}, {1350000, false},
    {1400000, false}, {1450000, false}, {1500000, false}, {1550000, false},
    {1600000, false}, {1650000, false}, {1700000, false}, {1750000, false},
    {1800000, false}, {1850000, false}, {1900000, false}, {1950000, false},
};

static const TestFrame testFrames30Fps[] = {
    {1000000, false}, {1033333, false}, {1066667, false}, {1100000, false},
    {1133333, false}, {1166667, false}, {1200000, false}, {1233333, false},
    {1266667, false}, {1300000, false}, {1333333, false}, {1366667, false},
    {1400000, false}, {1433333, false}, {1466667, false}, {1500000, false},
    {1533333, false}, {1566667, false}, {1600000, false}, {1633333, false},
};

static const TestFrame testFrames40Fps[] = {
    {1000000, false}, {1025000, true}, {1050000, false}, {1075000, false},
    {1100000, false}, {1125000, true}, {1150000, false}, {1175000, false},
    {1200000, false}, {1225000, true}, {1250000, false}, {1275000, false},
    {1300000, false}, {1325000, true}, {1350000, false}, {1375000, false},
    {1400000, false}, {1425000, true}, {1450000, false}, {1475000, false},
};

static const TestFrame testFrames60Fps[] = {
    {1000000, false}, {1016667, true}, {1033333, false}, {1050000, true},
    {1066667, false}, {1083333, true}, {1100000, false}, {1116667, true},
    {1133333, false}, {1150000, true}, {1166667, false}, {1183333, true},
    {1200000, false}, {1216667, true}, {1233333, false}, {1250000, true},
    {1266667, false}, {1283333, true}, {1300000, false}, {1316667, true},
};

static const TestFrame testFramesVariableFps[] = {
    // 40fps
    {1000000, false}, {1025000, true}, {1050000, false}, {1075000, false},
    {1100000, false}, {1125000, true}, {1150000, false}, {1175000, false},
    {1200000, false}, {1225000, true}, {1250000, false}, {1275000, false},
    {1300000, false}, {1325000, true}, {1350000, false}, {1375000, false},
    {1400000, false}, {1425000, true}, {1450000, false}, {1475000, false},
    // a timestamp jump plus switch to 20fps
    {2000000, false}, {2050000, false}, {2100000, false}, {2150000, false},
    {2200000, false}, {2250000, false}, {2300000, false}, {2350000, false},
    {2400000, false}, {2450000, false}, {2500000, false}, {2550000, false},
    {2600000, false}, {2650000, false}, {2700000, false}, {2750000, false},
    {2800000, false}, {2850000, false}, {2900000, false}, {2950000, false},
    // 60fps
    {2966667, false}, {2983333, true}, {3000000, false}, {3016667, true},
    {3033333, false}, {3050000, true}, {3066667, false}, {3083333, true},
    {3100000, false}, {3116667, true}, {3133333, false}, {3150000, true},
    {3166667, false}, {3183333, true}, {3200000, false}, {3216667, true},
    {3233333, false}, {3250000, true}, {3266667, false}, {3283333, true},
};

static const int kMaxTestJitterUs = 2000;
// return one of 1000, 0, -1000 as jitter.
static int GetJitter(size_t i) {
    return (1 - (i % 3)) * (kMaxTestJitterUs / 2);
}

struct MockComponentWrapper : public ComponentWrapper {
    std::vector<int32_t> mSubmittedBuffers;
    bool mEosSubmitted = false;

    status_t submitBuffer(int32_t bufferId, const sp<GraphicBuffer> &/*buffer*/,
                          int64_t /*timestamp*/, int fenceFd) override {
        mSubmittedBuffers.push_back(bufferId);
        if (fenceFd >= 0) {
            close(fenceFd);
        }
        return OK;
    }

    status_t submitEos(int32_t /*bufferId*/) override {
        mEosSubmitted = true;
        return OK;
    }

    void dispatchDataSpaceChanged(int32_t /*dataSpace*/, int32_t /*aspects*/,
                                  int32_t /*pixelFormat*/) override {
    }
};

class FrameDropperTest : public ::testing::Test {
public:
    FrameDropperTest() : mFrameDropper(new FrameDropper()) {
        EXPECT_EQ(OK, mFrameDropper->setMaxFrameRate(30.0));
    }

protected:
    void RunTest(const TestFrame* frames, size_t size) {
        for (size_t i = 0; i < size; ++i) {
            int jitter = GetJitter(i);
            int64_t testTimeUs = frames[i].timeUs + jitter;
            printf("time %lld, testTime %lld, jitter %d\n",
                    (long long)frames[i].timeUs, (long long)testTimeUs, jitter);
            EXPECT_EQ(frames[i].shouldDrop, mFrameDropper->shouldDrop(testTimeUs));
        }
    }

    sp<FrameDropper> mFrameDropper;
};

TEST_F(FrameDropperTest, TestInvalidMaxFrameRate) {
    EXPECT_EQ(OK, mFrameDropper->setMaxFrameRate(-1.0));
    EXPECT_NE(OK, mFrameDropper->setMaxFrameRate(0));
}

TEST_F(FrameDropperTest, Test20Fps) {
    RunTest(testFrames20Fps, ARRAY_SIZE(testFrames20Fps));
}

TEST_F(FrameDropperTest, Test30Fps) {
    RunTest(testFrames30Fps, ARRAY_SIZE(testFrames30Fps));
}

TEST_F(FrameDropperTest, Test40Fps) {
    RunTest(testFrames40Fps, ARRAY_SIZE(testFrames40Fps));
}

TEST_F(FrameDropperTest, Test60Fps) {
    RunTest(testFrames60Fps, ARRAY_SIZE(testFrames60Fps));
}

TEST_F(FrameDropperTest, TestVariableFps) {
    RunTest(testFramesVariableFps, ARRAY_SIZE(testFramesVariableFps));
}

/// Validates GBS frame replacement/dropping on stop avoids crashes.
TEST(GraphicBufferSourceTest, ScreenRecordingSimulation) {
#if COM_ANDROID_GRAPHICS_LIBGUI_FLAGS(WB_MEDIA_MIGRATION)
    printf("Running ScreenRecordingSimulation under WB_MEDIA_MIGRATION...\n"); fflush(stdout);

    sp<GraphicBufferSource> gbs = new GraphicBufferSource();
    sp<MockComponentWrapper> mockComponent = new MockComponentWrapper();

    // Configure GBS with 2 acquired buffers.
    uint64_t usage = GRALLOC_USAGE_HW_VIDEO_ENCODER;
    printf("Configuring GBS...\n"); fflush(stdout);
    status_t err = gbs->configure(mockComponent, HAL_DATASPACE_UNKNOWN, 2, 640, 480, usage);
    ASSERT_EQ(OK, err);

    // Add codec buffers.
    printf("Adding codec buffers...\n"); fflush(stdout);
    err = gbs->onInputBufferAdded(0);
    ASSERT_EQ(OK, err);
    err = gbs->onInputBufferAdded(1);
    ASSERT_EQ(OK, err);

    sp<Surface> surface = gbs->getSurface();
    ASSERT_NE(nullptr, surface);

    printf("Connecting surface...\n"); fflush(stdout);
    err = surface->connect(NATIVE_WINDOW_API_CPU, new StubSurfaceListener());
    ASSERT_EQ(OK, err);

    // Enable async mode for frame replacement.
    printf("Setting async mode to true...\n"); fflush(stdout);
    err = surface->setAsyncMode(true);
    ASSERT_EQ(OK, err);

    surface->setUsage(GRALLOC_USAGE_SW_WRITE_OFTEN);
    surface->setBuffersDimensions(640, 480);
    surface->setBuffersFormat(HAL_PIXEL_FORMAT_RGBA_8888);

    auto queueFrame = [&](int id, int64_t timestamp) {
        sp<GraphicBuffer> gb;
        sp<Fence> fence;
        printf("Dequeuing buffer %d...\n", id); fflush(stdout);
        status_t status = surface->dequeueBuffer(&gb, &fence);
        ASSERT_EQ(OK, status);

        SurfaceQueueBufferInput input;
        input.timestamp = timestamp;
        input.fence = fence;
        input.crop = Rect(0, 0, 640, 480);

        printf("Queuing buffer %d...\n", id); fflush(stdout);
        status = surface->queueBuffer(gb, input);
        ASSERT_EQ(OK, status);
    };

    // Queue 4 frames; create backlog.
    queueFrame(1, 1000);
    queueFrame(2, 2000);
    queueFrame(3, 3000);
    queueFrame(4, 4000);

    // Start GBS.
    printf("Starting GBS...\n"); fflush(stdout);
    err = gbs->start();
    ASSERT_EQ(OK, err);

    // Set stop time.
    printf("Setting stop time...\n"); fflush(stdout);
    err = gbs->setStopTimeUs(5);
    ASSERT_EQ(OK, err);

    // F1 completes, submit F3.
    printf("Simulating onInputBufferEmptied for buffer 0 (submits F3)...\n"); fflush(stdout);
    err = gbs->onInputBufferEmptied(0, -1);
    ASSERT_EQ(OK, err);

    // Queue F5; replace F4.
    queueFrame(5, 5000);

    // F2 completes, submit EOS.
    printf("Simulating onInputBufferEmptied for buffer 1 (submits EOS)...\n"); fflush(stdout);
    err = gbs->onInputBufferEmptied(1, -1);
    ASSERT_EQ(OK, err);

    // F3 completes, finish.
    printf("Simulating onInputBufferEmptied for buffer 0 again...\n"); fflush(stdout);
    err = gbs->onInputBufferEmptied(0, -1);
    ASSERT_EQ(OK, err);

    printf("Test finished successfully.\n"); fflush(stdout);
#else
    GTEST_SKIP() << "WB_MEDIA_MIGRATION flag is not enabled.";
#endif
}

} // namespace android
