/*
 * Copyright (C) 2014 The Android Open Source Project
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
#define LOG_TAG "SessionStatsBuilderTest"

#include <gtest/gtest.h>
#include <utils/Errors.h>
#include <system/camera_metadata.h>

#include "../utils/SessionStatsBuilder.h"

using namespace std;
using namespace android;

TEST(SessionStatsBuilderTest, FpsHistogramTest) {
    SessionStatsBuilder b{};

    int64_t requestCount, resultErrorCount;
    bool deviceError;
    pair<int32_t, int32_t> mostRequestedFpsRange;
    map<int, StreamStats> streamStatsMap;
    int32_t errorState;
    int32_t nightModeIndicator;
    int32_t aeMode;

    // Verify we get the most common FPS
    int64_t fc = 0;
    for (size_t i = 0; i < 10; i++, fc++) b.incFpsRequestedCount(30, 30, fc);
    for (size_t i = 0; i < 15; i++, fc++) b.incFpsRequestedCount(15, 30, fc);
    for (size_t i = 0; i < 20; i++, fc++) b.incFpsRequestedCount(15, 15, fc);
    for (size_t i = 0; i < 10; i++, fc++) b.incFpsRequestedCount(60, 60, fc);

    b.buildAndReset(&requestCount, &resultErrorCount,
        &deviceError, &mostRequestedFpsRange, &streamStatsMap, &errorState,
        &nightModeIndicator, &aeMode);
    ASSERT_EQ(mostRequestedFpsRange, make_pair(15, 15)) << "Incorrect most common FPS selected";

    // Verify empty stats behavior
    b.buildAndReset(&requestCount, &resultErrorCount,
        &deviceError, &mostRequestedFpsRange, &streamStatsMap, &errorState,
        &nightModeIndicator, &aeMode);
    ASSERT_EQ(mostRequestedFpsRange, make_pair(0, 0)) << "Incorrect empty stats FPS reported";

    // Verify one frame behavior
    b.incFpsRequestedCount(30, 30, 1);
    b.buildAndReset(&requestCount, &resultErrorCount,
        &deviceError, &mostRequestedFpsRange, &streamStatsMap, &errorState,
        &nightModeIndicator, &aeMode);
    ASSERT_EQ(mostRequestedFpsRange, make_pair(30, 30)) << "Incorrect single-frame FPS reported";

    // Verify overflow stats behavior
    fc = 0;
    for (size_t range = 1; range < SessionStatsBuilder::FPS_HISTOGRAM_MAX_SIZE + 2; range++) {
        int count = SessionStatsBuilder::FPS_HISTOGRAM_MAX_SIZE * 3;
        for (size_t i = 0; i < count - range; i++, fc++) b.incFpsRequestedCount(range, range, fc);
    }
    // Should have the oldest bucket dropped, so second oldest should be most common
    b.buildAndReset(&requestCount, &resultErrorCount,
        &deviceError, &mostRequestedFpsRange, &streamStatsMap, &errorState,
        &nightModeIndicator, &aeMode);
    ASSERT_EQ(mostRequestedFpsRange, make_pair(2, 2)) << "Incorrect stats overflow behavior";

}

TEST(SessionStatsBuilderTest, AeModeAndNightIndicatorTest) {
    SessionStatsBuilder b{};

    int64_t requestCount, resultErrorCount;
    bool deviceError;
    pair<int32_t, int32_t> mostRequestedFpsRange;
    map<int, StreamStats> streamStatsMap;
    int32_t errorState;
    int32_t nightModeIndicator;
    int32_t aeMode;

    // Verify default values
    ASSERT_EQ(b.getNightModeIndicator(), ANDROID_EXTENSION_NIGHT_MODE_INDICATOR_UNKNOWN);
    ASSERT_EQ(b.getAeMode(), -1);

    // Verify override logic: UNKNOWN -> OFF
    b.setNightModeIndicator(ANDROID_EXTENSION_NIGHT_MODE_INDICATOR_OFF);
    ASSERT_EQ(b.getNightModeIndicator(), ANDROID_EXTENSION_NIGHT_MODE_INDICATOR_OFF);

    // Verify override logic: OFF -> ON
    b.setNightModeIndicator(ANDROID_EXTENSION_NIGHT_MODE_INDICATOR_ON);
    ASSERT_EQ(b.getNightModeIndicator(), ANDROID_EXTENSION_NIGHT_MODE_INDICATOR_ON);

    // Verify override logic: ON -> OFF (ignored)
    b.setNightModeIndicator(ANDROID_EXTENSION_NIGHT_MODE_INDICATOR_OFF);
    ASSERT_EQ(b.getNightModeIndicator(), ANDROID_EXTENSION_NIGHT_MODE_INDICATOR_ON);

    b.setAeMode(2);
    ASSERT_EQ(b.getAeMode(), 2);

    // Verify buildAndReset returns set values and resets them
    b.buildAndReset(&requestCount, &resultErrorCount,
        &deviceError, &mostRequestedFpsRange, &streamStatsMap, &errorState,
        &nightModeIndicator, &aeMode);
    ASSERT_EQ(nightModeIndicator, ANDROID_EXTENSION_NIGHT_MODE_INDICATOR_ON);
    ASSERT_EQ(aeMode, 2);

    ASSERT_EQ(b.getNightModeIndicator(), ANDROID_EXTENSION_NIGHT_MODE_INDICATOR_UNKNOWN);
    ASSERT_EQ(b.getAeMode(), -1);

    // Verify buildAndReset returns default after reset
    b.buildAndReset(&requestCount, &resultErrorCount,
        &deviceError, &mostRequestedFpsRange, &streamStatsMap, &errorState,
        &nightModeIndicator, &aeMode);
    ASSERT_EQ(nightModeIndicator, ANDROID_EXTENSION_NIGHT_MODE_INDICATOR_UNKNOWN);
    ASSERT_EQ(aeMode, -1);

    // Verify override logic: UNKNOWN -> ON
    b.setNightModeIndicator(ANDROID_EXTENSION_NIGHT_MODE_INDICATOR_ON);
    ASSERT_EQ(b.getNightModeIndicator(), ANDROID_EXTENSION_NIGHT_MODE_INDICATOR_ON);

    // Verify override logic: ON -> UNKNOWN (ignored)
    b.setNightModeIndicator(ANDROID_EXTENSION_NIGHT_MODE_INDICATOR_UNKNOWN);
    ASSERT_EQ(b.getNightModeIndicator(), ANDROID_EXTENSION_NIGHT_MODE_INDICATOR_ON);
}

