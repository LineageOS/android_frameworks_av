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

#include <gtest/gtest.h>

#define LOG_TAG "APM_Test"
#include <android-base/file.h>
#include <log/log.h>

#include "EngineConfig.h"
#include "AudioAidlEngineConfigCreator.h"
#include "AudioAidlTestConstants.h"

using namespace android;

TEST(EngineConfigTestInit, LegacyVolumeGroupsLoadingIsTransactional) {
    engineConfig::VolumeGroups groups;
    ASSERT_TRUE(groups.empty());
    status_t status = engineConfig::parseLegacyVolumeFile(
            (base::GetExecutableDirectory() + "/test_invalid_apm_volume_tables.xml").c_str(),
            groups);
    ASSERT_NE(NO_ERROR, status);
    EXPECT_TRUE(groups.empty());
    status = engineConfig::parseLegacyVolumeFile(
            (base::GetExecutableDirectory() + "/test_apm_volume_tables.xml").c_str(),
            groups);
    ASSERT_EQ(NO_ERROR, status);
    EXPECT_FALSE(groups.empty());
}

TEST(EngineConfigTest, ConvertAutoEngineConfig) {
    using namespace android::test;
    using namespace media::audio::common;

    // 1. Construct AIDL AudioHalEngineConfig

    // Volume Groups
    // Curve points for SPEAKER
    auto point0 = AudioAidlEngineConfigCreator::createCurvePoint(
            test::kVolumeIndexMin, test::kSpeakerAttenuationPoint0);
    auto point40 = AudioAidlEngineConfigCreator::createCurvePoint(
            test::kVolumeIndexMax, test::kSpeakerAttenuationPoint40);

    auto speakerCurve = AudioAidlEngineConfigCreator::createVolumeCurve(
            AudioHalVolumeCurve::DeviceCategory::SPEAKER, {point0, point40});

    auto navvolGroup = AudioAidlEngineConfigCreator::createVolumeGroup(
            test::kNavVolGroupName, test::kVolumeIndexMinNav,
            test::kVolumeIndexMax, {speakerCurve});
    auto entertainmentGroup = AudioAidlEngineConfigCreator::createVolumeGroup(
            test::kEntertainmentGroupName, test::kVolumeIndexMin,
            test::kVolumeIndexMax, {speakerCurve});

    // Product Strategies
    // Strategy 1: oem_traffic_announcement
    auto taAttr = AudioAidlEngineConfigCreator::createAttributes(
            AudioUsage::ASSISTANCE_NAVIGATION_GUIDANCE, AudioContentType::UNKNOWN,
            AudioSource::DEFAULT, 0, {test::kOemTxTag});
    auto taAttrGroup = AudioAidlEngineConfigCreator::createAttributesGroup(
            {taAttr}, test::kNavVolGroupName);

    // Strategy 2: music
    auto musicAttr = AudioAidlEngineConfigCreator::createAttributes(
            AudioUsage::MEDIA);
    auto musicAttrGroup = AudioAidlEngineConfigCreator::createAttributesGroup(
            {musicAttr}, test::kEntertainmentGroupName, AudioStreamType::MUSIC);

    auto taStrategy = AudioAidlEngineConfigCreator::createProductStrategy(
            test::kOemTrafficAnnouncementStrategyName,
            test::kOemTrafficAnnouncementStrategyId, {taAttrGroup}, test::kTestAudioZone1);
    auto musicStrategy = AudioAidlEngineConfigCreator::createProductStrategy(
            test::kMusicStrategyName, test::kMusicStrategyId, {musicAttrGroup});

    // 2. Construct AudioHalEngineConfig
    auto aidlConfig = AudioAidlEngineConfigCreator::createEngineConfig(
            {taStrategy, musicStrategy}, {navvolGroup, entertainmentGroup});

    // 3. Convert to legacy config
    auto result = engineConfig::convert(aidlConfig);
    ASSERT_NE(nullptr, result.parsedConfig);
    EXPECT_EQ(0, result.nbSkippedElement);

    const auto& config = result.parsedConfig;
    EXPECT_EQ(1.0f, config->version);

    // 4. Verify Product Strategies
    ASSERT_EQ(2, config->productStrategies.size());

    // Strategy 1: oem_traffic_announcement
    const auto& ps1 = config->productStrategies[0];
    EXPECT_EQ(test::kOemTrafficAnnouncementStrategyName, ps1.name);
    EXPECT_EQ(test::kOemTrafficAnnouncementStrategyId, ps1.id);
    EXPECT_EQ(test::kTestAudioZone1, ps1.zoneId);
    ASSERT_EQ(1, ps1.attributesGroups.size());
    EXPECT_EQ(test::kNavVolGroupName, ps1.attributesGroups[0].volumeGroup);
    EXPECT_EQ(AUDIO_STREAM_DEFAULT, ps1.attributesGroups[0].stream);
    ASSERT_EQ(1, ps1.attributesGroups[0].attributesVect.size());
    EXPECT_EQ(AUDIO_USAGE_ASSISTANCE_NAVIGATION_GUIDANCE,
              ps1.attributesGroups[0].attributesVect[0].usage);
    EXPECT_STREQ(test::kOemTxTag, ps1.attributesGroups[0].attributesVect[0].tags);

    // Strategy 2: music
    const auto& ps2 = config->productStrategies[1];
    EXPECT_EQ(test::kMusicStrategyName, ps2.name);
    EXPECT_EQ(test::kMusicStrategyId, ps2.id);
    EXPECT_EQ(test::kDefaultAudioZoneId, ps2.zoneId); // default
    ASSERT_EQ(1, ps2.attributesGroups.size());
    EXPECT_EQ(test::kEntertainmentGroupName, ps2.attributesGroups[0].volumeGroup);
    EXPECT_EQ(AUDIO_STREAM_MUSIC, ps2.attributesGroups[0].stream);
    ASSERT_EQ(1, ps2.attributesGroups[0].attributesVect.size());
    EXPECT_EQ(AUDIO_USAGE_MEDIA, ps2.attributesGroups[0].attributesVect[0].usage);

    // Verify Volume Groups
    ASSERT_EQ(2, config->volumeGroups.size());

    // Volume Group 1: navvol
    const auto& vg1 = config->volumeGroups[0];
    EXPECT_EQ(test::kNavVolGroupName, vg1.name);
    EXPECT_EQ(test::kVolumeIndexMinNav, vg1.indexMin);
    EXPECT_EQ(test::kVolumeIndexMax, vg1.indexMax);
    ASSERT_EQ(1, vg1.volumeCurves.size());
    EXPECT_EQ("DEVICE_CATEGORY_SPEAKER", vg1.volumeCurves[0].deviceCategory);
    ASSERT_EQ(2, vg1.volumeCurves[0].curvePoints.size());
    EXPECT_EQ(test::kVolumeIndexMin, vg1.volumeCurves[0].curvePoints[0].index);
    EXPECT_EQ(test::kSpeakerAttenuationPoint0, vg1.volumeCurves[0].curvePoints[0].attenuationInMb);
    EXPECT_EQ(test::kVolumeIndexMax, vg1.volumeCurves[0].curvePoints[1].index);
    EXPECT_EQ(test::kSpeakerAttenuationPoint40, vg1.volumeCurves[0].curvePoints[1].attenuationInMb);
}
