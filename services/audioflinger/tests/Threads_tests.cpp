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

#define LOG_TAG "AfThreads_tests"

// go/keep-sorted start
#include <com_android_media_audioserver.h>
#include <gtest/gtest.h>
#include <system/audio.h>
// go/keep-sorted end

#include "IAfThread.h"

namespace android {

TEST(AfThreadsTest, AmbisonicsIsValidPcmSinkChannelMask) {
    if (!com::android::media::audioserver::ambisonics_updownmix()) {
        GTEST_SKIP() << "ambisonics_updownmix flag disabled";
    }

    // 1. Valid ACN channel masks (channel count <= FCC_LIMIT (12))
    EXPECT_TRUE(IAfThreadBase::isValidPcmSinkChannelMask(AUDIO_CHANNEL_ACN_ORDER_1));  // 4 ch.
    EXPECT_TRUE(IAfThreadBase::isValidPcmSinkChannelMask(AUDIO_CHANNEL_ACN_ORDER_2));  // 9 ch.
    EXPECT_TRUE(IAfThreadBase::isValidPcmSinkChannelMask(AUDIO_CHANNEL_ACN_ORDER_5_HRZ));  // 11 ch.

    // 2. Channel count > FCC_LIMIT (12) (e.g. Order 3 = 16 channels) should return false
    EXPECT_FALSE(IAfThreadBase::isValidPcmSinkChannelMask(AUDIO_CHANNEL_ACN_ORDER_3));

    // 3. Invalid channel mask (e.g. AUDIO_CHANNEL_NONE)
    EXPECT_FALSE(IAfThreadBase::isValidPcmSinkChannelMask(AUDIO_CHANNEL_NONE));
}

} // namespace android
