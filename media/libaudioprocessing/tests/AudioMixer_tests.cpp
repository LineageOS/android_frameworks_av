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

#define LOG_TAG "AudioMixer_tests"

// go/keep-sorted start
#include <com_android_media_audioserver.h>
#include <gtest/gtest.h>
#include <media/AudioMixer.h>
#include <media/BufferProviders.h>
// go/keep-sorted end

namespace android {

TEST(AudioMixerTest, AmbisonicsChannelMixSupport) {
    if (!com::android::media::audioserver::ambisonics_updownmix()) {
        GTEST_SKIP() << "ambisonics_updownmix flag disabled";
    }

    constexpr size_t kFrameCount = 1024;
    constexpr uint32_t kSampleRate = 48000;
    AudioMixer mixer(kFrameCount, kSampleRate, /*testOnly*/ true);
    ASSERT_FALSE(DownmixerBufferProvider::isMultichannelCapable());

    constexpr int kTrackName = 1;
    constexpr int kSessionId = 100;

    // 1. Create track initially with positional channel mask (default mixer mask is stereo)
    status_t status = mixer.create(kTrackName, AUDIO_CHANNEL_OUT_STEREO,
                                   AUDIO_FORMAT_PCM_FLOAT, kSessionId);
    ASSERT_EQ(OK, status);

    // 2. Set both mixer channel mask and track channel mask to ACN (Order 3 and Order 1)
    // First set MIXER_CHANNEL_MASK to ACN Order 3
    mixer.setParameter(kTrackName, AudioMixer::TRACK, AudioMixer::MIXER_CHANNEL_MASK,
                       reinterpret_cast<void*>(static_cast<uintptr_t>(AUDIO_CHANNEL_ACN_ORDER_3)));

    // Then set track CHANNEL_MASK to ACN Order 1 (both representations are ACN -> matches
    // isAcnMatch)
    mixer.setParameter(kTrackName, AudioMixer::TRACK, AudioMixer::CHANNEL_MASK,
                       reinterpret_cast<void*>(static_cast<uintptr_t>(AUDIO_CHANNEL_ACN_ORDER_1)));

    // 3. Setting track CHANNEL_MASK to positional mask while mixer mask is ACN fails downmix setup
    // (representation mismatch). setParameter resets internal downmix provider to nullptr.
    mixer.setParameter(kTrackName, AudioMixer::TRACK, AudioMixer::CHANNEL_MASK,
                       reinterpret_cast<void*>(static_cast<uintptr_t>(AUDIO_CHANNEL_OUT_STEREO)));

    mixer.destroy(kTrackName);
}

} // namespace android
