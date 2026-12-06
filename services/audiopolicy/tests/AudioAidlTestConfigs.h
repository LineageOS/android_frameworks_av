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

#pragma once

#include <string>
#include <vector>

#include <android/media/AudioPolicyConfig.h>
#include <android/media/AudioRoute.h>
#include <android/media/audio/common/AudioChannelLayout.h>
#include <android/media/audio/common/AudioDevice.h>
#include <android/media/audio/common/AudioDeviceAddress.h>
#include <android/media/audio/common/AudioDeviceDescription.h>
#include <android/media/audio/common/AudioDeviceType.h>
#include <android/media/audio/common/AudioFormatDescription.h>
#include <android/media/audio/common/AudioFormatType.h>
#include <android/media/audio/common/AudioIoFlags.h>
#include <android/media/audio/common/AudioInputFlags.h>
#include <android/media/audio/common/AudioOutputFlags.h>
#include <android/media/audio/common/AudioPort.h>
#include <android/media/audio/common/AudioPortDeviceExt.h>
#include <android/media/audio/common/AudioPortExt.h>
#include <android/media/audio/common/AudioPortMixExt.h>
#include <android/media/audio/common/AudioProfile.h>
#include <android/media/audio/common/PcmType.h>

namespace android {

class AudioAidlTestConfigs {
  public:
    static media::audio::common::AudioFormatDescription createPcmFormat(
            media::audio::common::PcmType pcmType);

    static media::audio::common::AudioChannelLayout createChannelLayout(int32_t layoutMask);

    static media::audio::common::AudioProfile createProfile(
            const media::audio::common::AudioFormatDescription& format,
            const std::vector<media::audio::common::AudioChannelLayout>& channelMasks,
            const std::vector<int32_t>& sampleRates);

    static media::audio::common::AudioPort createPort(
            int32_t id, const std::string& name,
            const std::vector<media::audio::common::AudioProfile>& profiles,
            const media::audio::common::AudioIoFlags& flags,
            const media::audio::common::AudioPortExt& ext);

    static media::audio::common::AudioPort createDevicePort(
            int32_t id, const std::string& name, media::audio::common::AudioDeviceType type,
            bool isInput,
            const std::string& connection, int32_t flags = 0, const std::string& address = "",
            const std::vector<media::audio::common::AudioFormatDescription>& encodedFormats = {},
            const std::vector<media::audio::common::AudioProfile>& profiles = {});

    static media::audio::common::AudioPort createMixPort(
            int32_t id, const std::string& name, const media::audio::common::AudioIoFlags& flags,
            const std::vector<media::audio::common::AudioProfile>& profiles,
            int32_t maxOpenCount = 0, int32_t maxActiveCount = 0);

    static media::AudioRoute createRoute(const std::vector<int32_t>& sourcePortIds,
                                         int32_t sinkPortId, bool isExclusive = false);

    static media::AudioHwModule createModule(
            const std::string& name,
            const std::vector<media::audio::common::AudioPort>& ports,
            const std::vector<media::AudioRoute>& routes,
            int32_t handle = 0);

    static media::AudioPolicyConfig createConfig(const std::vector<media::AudioHwModule>& modules);

    // --- High-level Test Configurations ---

    static media::AudioPolicyConfig createPrimaryOnlyConfig();

    static media::AudioPolicyConfig createBluetoothConfig();

    static media::AudioPolicyConfig createRemoteSubmixConfig();
};

}  // namespace android
