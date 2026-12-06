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

#include <android/media/audio/common/AudioHalEngineConfig.h>
#include <android/media/audio/common/AudioHalProductStrategy.h>
#include <android/media/audio/common/AudioHalAttributesGroup.h>
#include <android/media/audio/common/AudioAttributes.h>
#include <android/media/audio/common/AudioHalVolumeGroup.h>
#include <android/media/audio/common/AudioHalVolumeCurve.h>

namespace android {
namespace test {

class AudioAidlEngineConfigCreator {
  public:
    using AudioAttributes = media::audio::common::AudioAttributes;
    using AudioHalAttributesGroup = media::audio::common::AudioHalAttributesGroup;
    using AudioHalProductStrategy = media::audio::common::AudioHalProductStrategy;
    using AudioHalVolumeCurve = media::audio::common::AudioHalVolumeCurve;
    using AudioHalVolumeGroup = media::audio::common::AudioHalVolumeGroup;
    using AudioHalEngineConfig = media::audio::common::AudioHalEngineConfig;
    using AudioStreamType = media::audio::common::AudioStreamType;
    using AudioUsage = media::audio::common::AudioUsage;
    using AudioContentType = media::audio::common::AudioContentType;
    using AudioSource = media::audio::common::AudioSource;

    static AudioAttributes createAttributes(
            AudioUsage usage, AudioContentType contentType = AudioContentType::UNKNOWN,
            AudioSource source = AudioSource::DEFAULT, int32_t flags = 0,
            const std::vector<std::string>& tags = {}) {
        AudioAttributes attr;
        attr.contentType = contentType;
        attr.usage = usage;
        attr.source = source;
        attr.flags = flags;
        attr.tags = tags;
        return attr;
    }

    static AudioHalAttributesGroup createAttributesGroup(
            const std::vector<AudioAttributes>& attributes,
            const std::string& volumeGroupName,
            AudioStreamType streamType = AudioStreamType::INVALID) {
        AudioHalAttributesGroup group;
        group.streamType = streamType;
        group.volumeGroupName = volumeGroupName;
        group.attributes = attributes;
        return group;
    }

    static AudioHalProductStrategy createProductStrategy(
            const std::string& name, int32_t id,
            const std::vector<AudioHalAttributesGroup>& attributesGroups,
            int32_t zoneId = 0) {
        AudioHalProductStrategy strategy;
        strategy.name = name;
        strategy.id = id;
        strategy.attributesGroups = attributesGroups;
        strategy.zoneId = zoneId;
        return strategy;
    }

    static AudioHalVolumeCurve::CurvePoint createCurvePoint(int8_t index, int32_t attenuationMb) {
        AudioHalVolumeCurve::CurvePoint point;
        point.index = index;
        point.attenuationMb = attenuationMb;
        return point;
    }

    static AudioHalVolumeCurve createVolumeCurve(
            AudioHalVolumeCurve::DeviceCategory deviceCategory,
            const std::vector<AudioHalVolumeCurve::CurvePoint>& curvePoints) {
        AudioHalVolumeCurve curve;
        curve.deviceCategory = deviceCategory;
        curve.curvePoints = curvePoints;
        return curve;
    }

    static AudioHalVolumeGroup createVolumeGroup(
            const std::string& name, int32_t minIndex, int32_t maxIndex,
            const std::vector<AudioHalVolumeCurve>& volumeCurves) {
        AudioHalVolumeGroup group;
        group.name = name;
        group.minIndex = minIndex;
        group.maxIndex = maxIndex;
        group.volumeCurves = volumeCurves;
        return group;
    }

    static AudioHalEngineConfig createEngineConfig(
            const std::vector<AudioHalProductStrategy>& productStrategies,
            const std::vector<AudioHalVolumeGroup>& volumeGroups,
            int32_t defaultProductStrategyId = -1) {
        AudioHalEngineConfig config;
        config.productStrategies = productStrategies;
        config.volumeGroups = volumeGroups;
        config.defaultProductStrategyId = defaultProductStrategyId;
        return config;
    }
};

}  // namespace test
}  // namespace android
