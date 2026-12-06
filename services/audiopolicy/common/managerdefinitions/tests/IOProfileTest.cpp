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

#include <gtest/gtest.h>

#include "IOProfile.h"

using namespace android;

TEST(IOProfileTest, ConstructorAndInitialState) {
    sp<IOProfile> profile = new IOProfile("test_profile", AUDIO_PORT_ROLE_SOURCE);

    EXPECT_EQ("test_profile", profile->getName());
    EXPECT_EQ("test_profile", profile->getTagName());
    EXPECT_EQ(AUDIO_PORT_ROLE_SOURCE, profile->getRole());
    EXPECT_EQ(AUDIO_PORT_TYPE_MIX, profile->getType());
    EXPECT_EQ(0u, profile->curOpenCount);
    EXPECT_EQ(0u, profile->curActiveCount);

    // For SOURCE role (playback), default mixer behavior should be inserted
    const auto& mixerBehaviors = profile->getMixerBehaviors();
    EXPECT_FALSE(mixerBehaviors.empty());
    EXPECT_TRUE(mixerBehaviors.count(AUDIO_MIXER_BEHAVIOR_DEFAULT) > 0);
}

TEST(IOProfileTest, ConstructorForSinkState) {
    sp<IOProfile> profile = new IOProfile("test_profile", AUDIO_PORT_ROLE_SINK);

    EXPECT_EQ("test_profile", profile->getName());
    EXPECT_EQ(AUDIO_PORT_ROLE_SINK, profile->getRole());
    EXPECT_EQ(AUDIO_PORT_TYPE_MIX, profile->getType());
    EXPECT_EQ(0u, profile->curOpenCount);
    EXPECT_EQ(0u, profile->curActiveCount);

    // For SINK role (capture), no default mixer behavior
    const auto& mixerBehaviors = profile->getMixerBehaviors();
    EXPECT_TRUE(mixerBehaviors.empty());
}

TEST(IOProfileTest, SetFlagsAndMixerBehaviors) {
    sp<IOProfile> profile = new IOProfile("test_profile", AUDIO_PORT_ROLE_SOURCE);

    profile->setFlags(AUDIO_OUTPUT_FLAG_BIT_PERFECT);
    EXPECT_EQ(AUDIO_OUTPUT_FLAG_BIT_PERFECT, profile->getFlags());

    const auto& mixerBehaviors = profile->getMixerBehaviors();
    EXPECT_TRUE(mixerBehaviors.count(AUDIO_MIXER_BEHAVIOR_DEFAULT) > 0);
    EXPECT_TRUE(mixerBehaviors.count(AUDIO_MIXER_BEHAVIOR_BIT_PERFECT) > 0);
}

TEST(IOProfileTest, SetFlagsMmapNoIrqInput) {
    sp<IOProfile> profile = new IOProfile("test_profile", AUDIO_PORT_ROLE_SINK);

    profile->maxActiveCount = 5;                     // set some non-zero value
    profile->setFlags(AUDIO_INPUT_FLAG_MMAP_NOIRQ);  // will reset maxActiveCount
    EXPECT_EQ(0u, profile->maxActiveCount);
}

TEST(IOProfileTest, CanOpenNewIo) {
    sp<IOProfile> profile = new IOProfile("test_profile", AUDIO_PORT_ROLE_SOURCE);
    profile->maxOpenCount = 2;

    EXPECT_TRUE(profile->canOpenNewIo());
    profile->curOpenCount = 1;
    EXPECT_TRUE(profile->canOpenNewIo());
    profile->curOpenCount = 2;
    EXPECT_FALSE(profile->canOpenNewIo());

    // maxOpenCount = 0 means no limit
    profile->maxOpenCount = 0;
    EXPECT_TRUE(profile->canOpenNewIo());
}

TEST(IOProfileTest, CanStartNewIo) {
    sp<IOProfile> profile = new IOProfile("test_profile", AUDIO_PORT_ROLE_SOURCE);
    profile->maxActiveCount = 2;

    EXPECT_TRUE(profile->canStartNewIo());
    profile->curActiveCount = 1;
    EXPECT_TRUE(profile->canStartNewIo());
    profile->curActiveCount = 2;
    EXPECT_FALSE(profile->canStartNewIo());

    // maxActiveCount = 0 means no limit
    profile->maxActiveCount = 0;
    EXPECT_TRUE(profile->canStartNewIo());
}

TEST(IOProfileTest, SupportedDevicesManagement) {
    sp<IOProfile> profile = new IOProfile("test_profile", AUDIO_PORT_ROLE_SOURCE);
    EXPECT_FALSE(profile->hasSupportedDevices());

    sp<DeviceDescriptor> device1 = new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER);
    sp<DeviceDescriptor> device2 = new DeviceDescriptor(AUDIO_DEVICE_OUT_WIRED_HEADSET);

    // Set device1 as dynamic so it can be removed
    device1->setDynamic();

    profile->addSupportedDevice(device1);
    EXPECT_TRUE(profile->hasSupportedDevices());
    EXPECT_EQ(1u, profile->getSupportedDevices().size());
    EXPECT_TRUE(profile->getSupportedDevices().contains(device1));

    profile->addSupportedDevice(device2);
    EXPECT_EQ(2u, profile->getSupportedDevices().size());

    profile->removeSupportedDevice(device1);
    EXPECT_EQ(1u, profile->getSupportedDevices().size());
    EXPECT_FALSE(profile->getSupportedDevices().contains(device1));
    EXPECT_TRUE(profile->getSupportedDevices().contains(device2));

    profile->clearSupportedDevices();
    EXPECT_FALSE(profile->hasSupportedDevices());
    EXPECT_EQ(0u, profile->getSupportedDevices().size());
}

TEST(IOProfileTest, AreAllDevicesSupported) {
    sp<IOProfile> profile = new IOProfile("test_profile", AUDIO_PORT_ROLE_SOURCE);

    sp<DeviceDescriptor> device1 = new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER);
    sp<DeviceDescriptor> device2 = new DeviceDescriptor(AUDIO_DEVICE_OUT_WIRED_HEADSET);
    sp<DeviceDescriptor> device3 = new DeviceDescriptor(AUDIO_DEVICE_OUT_EARPIECE);

    profile->addSupportedDevice(device1);
    profile->addSupportedDevice(device2);

    DeviceVector devicesEmpty;
    EXPECT_TRUE(profile->areAllDevicesSupported(devicesEmpty));

    DeviceVector devicesAllSupported;
    devicesAllSupported.add(device1);
    devicesAllSupported.add(device2);
    EXPECT_TRUE(profile->areAllDevicesSupported(devicesAllSupported));

    DeviceVector devicesSomeSupported;
    devicesSomeSupported.add(device1);
    devicesSomeSupported.add(device3);
    EXPECT_FALSE(profile->areAllDevicesSupported(devicesSomeSupported));
}

TEST(IOProfileTest, AreAllDevicesRoutable) {
    sp<IOProfile> profile = new IOProfile("test_profile", AUDIO_PORT_ROLE_SOURCE);

    sp<DeviceDescriptor> device1 = new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER);
    sp<DeviceDescriptor> device2 = new DeviceDescriptor(AUDIO_DEVICE_OUT_WIRED_HEADSET);
    sp<DeviceDescriptor> device3 = new DeviceDescriptor(AUDIO_DEVICE_OUT_EARPIECE);

    profile->addRoutableDevice(device1);
    profile->addRoutableDevice(device2);

    DeviceVector devicesEmpty;
    EXPECT_TRUE(profile->areAllDevicesRoutable(devicesEmpty));

    DeviceVector devicesAllRoutable;
    devicesAllRoutable.add(device1);
    devicesAllRoutable.add(device2);
    EXPECT_TRUE(profile->areAllDevicesRoutable(devicesAllRoutable));

    DeviceVector devicesSomeRoutable;
    devicesSomeRoutable.add(device1);
    devicesSomeRoutable.add(device3);
    EXPECT_FALSE(profile->areAllDevicesRoutable(devicesSomeRoutable));
}

TEST(IOProfileTest, SupportsDevice) {
    sp<IOProfile> profile = new IOProfile("test_profile", AUDIO_PORT_ROLE_SOURCE);
    sp<DeviceDescriptor> speaker = new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER);
    sp<DeviceDescriptor> headset = new DeviceDescriptor(AUDIO_DEVICE_OUT_WIRED_HEADSET);

    profile->addSupportedDevice(speaker);

    // AUDIO_DEVICE_OUT_SPEAKER does not distinguish on address by default
    EXPECT_TRUE(profile->supportsDevice(speaker));
    EXPECT_FALSE(profile->supportsDevice(headset));

    // Test forceCheckOnAddress
    EXPECT_TRUE(profile->supportsDevice(speaker, true));
}

TEST(IOProfileTest, RoutesToDevice) {
    sp<IOProfile> profile = new IOProfile("test_profile", AUDIO_PORT_ROLE_SOURCE);
    sp<DeviceDescriptor> speaker = new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER);

    profile->addSupportedDevice(speaker);

    // By default, HalId is 0 (AUDIO_PORT_HANDLE_NONE)
    EXPECT_EQ(0, profile->getHalId());

    // Even if 'check_route_in_get_audio_mix_port' flag is true, it should fallback to
    // supportsDevice if HalId is NONE
    EXPECT_TRUE(profile->routesToDevice(speaker));

    // Set HalId to something else
    profile->setHalIdForTest(1);
    profile->addRoutableDevice(speaker);
    EXPECT_TRUE(profile->routesToDevice(speaker));

    sp<DeviceDescriptor> headset = new DeviceDescriptor(AUDIO_DEVICE_OUT_WIRED_HEADSET);
    EXPECT_FALSE(profile->routesToDevice(headset));
}

TEST(IOProfileTest, GetCompatibilityScorePlayback) {
    sp<IOProfile> profile = new IOProfile("playback_profile", AUDIO_PORT_ROLE_SOURCE);
    sp<DeviceDescriptor> speaker = new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER);
    profile->addSupportedDevice(speaker);

    sp<AudioProfile> audioProfile =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, AUDIO_CHANNEL_OUT_STEREO, 44100);
    profile->addAudioProfile(audioProfile);

    DeviceVector devices;
    devices.add(speaker);

    uint32_t updatedSamplingRate = 0;
    audio_format_t updatedFormat = AUDIO_FORMAT_DEFAULT;
    audio_channel_mask_t updatedChannelMask = AUDIO_CHANNEL_NONE;

    // 1. Exact Match
    EXPECT_EQ(IOProfile::EXACT_MATCH,
              profile->getCompatibilityScore(
                      devices, 44100, &updatedSamplingRate, AUDIO_FORMAT_PCM_16_BIT, &updatedFormat,
                      AUDIO_CHANNEL_OUT_STEREO, &updatedChannelMask, AUDIO_OUTPUT_FLAG_NONE));
    EXPECT_EQ(44100u, updatedSamplingRate);
    EXPECT_EQ(AUDIO_FORMAT_PCM_16_BIT, updatedFormat);
    EXPECT_EQ(AUDIO_CHANNEL_OUT_STEREO, updatedChannelMask);

    // 2. No Match - Device not supported
    sp<DeviceDescriptor> earpiece = new DeviceDescriptor(AUDIO_DEVICE_OUT_EARPIECE);
    DeviceVector devicesUnsupported;
    devicesUnsupported.add(earpiece);
    EXPECT_EQ(IOProfile::NO_MATCH, profile->getCompatibilityScore(devicesUnsupported, 44100,
                                                                  nullptr, AUDIO_FORMAT_PCM_16_BIT,
                                                                  nullptr, AUDIO_CHANNEL_OUT_STEREO,
                                                                  nullptr, AUDIO_OUTPUT_FLAG_NONE));

    // 3. No Match - Config not supported (Playback requires exact match
    //    (for non-MMAP/non-BitPerfect)
    EXPECT_EQ(IOProfile::NO_MATCH,
              profile->getCompatibilityScore(devices, 48000, nullptr, AUDIO_FORMAT_PCM_16_BIT,
                                             nullptr, AUDIO_CHANNEL_OUT_STEREO, nullptr,
                                             AUDIO_OUTPUT_FLAG_NONE));
}

TEST(IOProfileTest, GetCompatibilityScoreRecord) {
    sp<IOProfile> profile = new IOProfile("record_profile", AUDIO_PORT_ROLE_SINK);
    sp<DeviceDescriptor> mic = new DeviceDescriptor(AUDIO_DEVICE_IN_BUILTIN_MIC);
    profile->addSupportedDevice(mic);

    sp<AudioProfile> audioProfile =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, AUDIO_CHANNEL_IN_MONO, 44100);
    profile->addAudioProfile(audioProfile);

    DeviceVector devices;
    devices.add(mic);

    uint32_t updatedSamplingRate = 0;
    audio_format_t updatedFormat = AUDIO_FORMAT_DEFAULT;
    audio_channel_mask_t updatedChannelMask = AUDIO_CHANNEL_NONE;

    // 1. Exact Match (both config and flags match)
    //    Profile flags default to 0 (NONE). Requested flags 0 (NONE).
    EXPECT_EQ(IOProfile::EXACT_MATCH,
              profile->getCompatibilityScore(
                      devices, 44100, &updatedSamplingRate, AUDIO_FORMAT_PCM_16_BIT, &updatedFormat,
                      AUDIO_CHANNEL_IN_MONO, &updatedChannelMask, AUDIO_INPUT_FLAG_NONE));
    EXPECT_EQ(44100u, updatedSamplingRate);
    EXPECT_EQ(AUDIO_FORMAT_PCM_16_BIT, updatedFormat);
    EXPECT_EQ(AUDIO_CHANNEL_IN_MONO, updatedChannelMask);

    // 2. Partial Match With Config (Config matches exactly, flags match partially)
    //    Profile flags: NONE. Requested flags: FAST.
    //    unmatchedFlag = NONE ^ FAST = FAST -> flagsCompatibleScore = PARTIAL_MATCH
    //    Config matches exactly -> checkExactAudioProfile passes.
    //    Result should be PARTIAL_MATCH_WITH_CONFIG.
    EXPECT_EQ(IOProfile::PARTIAL_MATCH_WITH_CONFIG,
              profile->getCompatibilityScore(devices, 44100, nullptr, AUDIO_FORMAT_PCM_16_BIT,
                                             nullptr, AUDIO_CHANNEL_IN_MONO, nullptr,
                                             AUDIO_INPUT_FLAG_FAST));

    // 3. Partial Match With Flag (Config matches partially, flags match exactly)
    //    Profile flags: NONE. Requested flags: NONE. -> flagsCompatibleScore = EXACT_MATCH
    //    Config matches partially -> checkCompatibleAudioProfile passes,
    //    but checkExactAudioProfile fails.
    //    Profile has 44100, request 48000.
    EXPECT_EQ(IOProfile::PARTIAL_MATCH_WITH_FLAG,
              profile->getCompatibilityScore(
                      devices, 48000, &updatedSamplingRate, AUDIO_FORMAT_PCM_16_BIT, &updatedFormat,
                      AUDIO_CHANNEL_IN_MONO, &updatedChannelMask, AUDIO_INPUT_FLAG_NONE));
    // checkCompatibleAudioProfile updates the config to match supported
    EXPECT_EQ(44100u, updatedSamplingRate);
    EXPECT_EQ(AUDIO_FORMAT_PCM_16_BIT, updatedFormat);
    EXPECT_EQ(AUDIO_CHANNEL_IN_MONO, updatedChannelMask);

    // 4. Partial Match (both config and flags match partially)
    //    Profile flags: NONE. Requested flags: FAST. -> flagsCompatibleScore = PARTIAL_MATCH
    //    Profile has 44100, request 48000. -> config matches partially
    EXPECT_EQ(IOProfile::PARTIAL_MATCH,
              profile->getCompatibilityScore(devices, 48000, nullptr, AUDIO_FORMAT_PCM_16_BIT,
                                             nullptr, AUDIO_CHANNEL_IN_MONO, nullptr,
                                             AUDIO_INPUT_FLAG_FAST));
}

TEST(IOProfileTest, AsAudioPort) {
    sp<IOProfile> profile = new IOProfile("test_profile", AUDIO_PORT_ROLE_SOURCE);
    sp<AudioPort> port = profile->asAudioPort();
    ASSERT_NE(nullptr, port.get());
    EXPECT_EQ("test_profile", port->getName());
}

TEST(IOProfileTest, IsCompatibleProfileForFlags) {
    // For Playback (SOURCE)
    {
        sp<IOProfile> profile = new IOProfile("playback_profile", AUDIO_PORT_ROLE_SOURCE);
        profile->setFlags(AUDIO_OUTPUT_FLAG_DIRECT);

        // Direct profile is compatible with Direct request
        EXPECT_TRUE(profile->isCompatibleProfileForFlags(AUDIO_OUTPUT_FLAG_DIRECT));
        // Direct profile is NOT compatible with NONE request
        EXPECT_FALSE(profile->isCompatibleProfileForFlags(AUDIO_OUTPUT_FLAG_NONE));

        // NONE profile
        sp<IOProfile> profileNone = new IOProfile("playback_profile_none", AUDIO_PORT_ROLE_SOURCE);
        // NONE profile is NOT compatible with DIRECT request
        EXPECT_FALSE(profileNone->isCompatibleProfileForFlags(AUDIO_OUTPUT_FLAG_DIRECT));

        // Profile: DIRECT | DEEP_BUFFER
        sp<IOProfile> profileDirectDeep =
                new IOProfile("playback_profile_direct_deep", AUDIO_PORT_ROLE_SOURCE);
        profileDirectDeep->setFlags(AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_DEEP_BUFFER);

        // DIRECT | DEEP_BUFFER profile is compatible with DIRECT request
        EXPECT_TRUE(profileDirectDeep->isCompatibleProfileForFlags(AUDIO_OUTPUT_FLAG_DIRECT));

        // DIRECT profile is NOT compatible with DIRECT | DEEP_BUFFER request
        EXPECT_FALSE(profile->isCompatibleProfileForFlags(AUDIO_OUTPUT_FLAG_DIRECT |
                                                          AUDIO_OUTPUT_FLAG_DEEP_BUFFER));
    }

    // For Record (SINK)
    {
        sp<IOProfile> profile = new IOProfile("record_profile", AUDIO_PORT_ROLE_SINK);
        profile->setFlags(AUDIO_INPUT_FLAG_NONE);

        // Profile: NONE, Request: NONE -> EXACT_MATCH (Compatible)
        EXPECT_TRUE(profile->isCompatibleProfileForFlags(AUDIO_INPUT_FLAG_NONE));

        // Profile: NONE, Request: FAST -> PARTIAL_MATCH (Compatible)
        EXPECT_TRUE(profile->isCompatibleProfileForFlags(AUDIO_INPUT_FLAG_FAST));

        // Profile: NONE, Request: MMAP_NOIRQ -> NO_MATCH (Not Compatible)
        EXPECT_FALSE(profile->isCompatibleProfileForFlags(AUDIO_INPUT_FLAG_MMAP_NOIRQ));
    }
}

struct MmapVoipFlagsCompatParam {
    const char* profileName;
    audio_output_flags_t profileFlags;
    audio_output_flags_t requestedFlags;
    bool expectedMatch;
    const char* testName;

    MmapVoipFlagsCompatParam(const char* name, uint32_t pFlags, uint32_t rFlags, bool match,
                             const char* tName)
        : profileName(name),
          profileFlags(static_cast<audio_output_flags_t>(pFlags)),
          requestedFlags(static_cast<audio_output_flags_t>(rFlags)),
          expectedMatch(match),
          testName(tName) {}
};

class IOProfileMmapAndVoipFlagsCompatibilityTest
    : public ::testing::TestWithParam<MmapVoipFlagsCompatParam> {};

TEST_P(IOProfileMmapAndVoipFlagsCompatibilityTest, CheckFlagCompatibility) {
    const auto& param = GetParam();
    sp<IOProfile> profile = new IOProfile(param.profileName, AUDIO_PORT_ROLE_SOURCE);
    profile->setFlags(param.profileFlags);
    EXPECT_EQ(param.expectedMatch, profile->isCompatibleProfileForFlags(param.requestedFlags))
            << "Profile: " << param.profileName << ", ProfileFlags: 0x" << std::hex
            << param.profileFlags << ", RequestedFlags: 0x" << std::hex << param.requestedFlags;
}

INSTANTIATE_TEST_SUITE_P(
        IOProfileTest, IOProfileMmapAndVoipFlagsCompatibilityTest,
        ::testing::Values(
                MmapVoipFlagsCompatParam{"generic_mmap",
                                         AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ,
                                         AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ,
                                         true, "GenericMmap_ExactMmapMatch"},
                MmapVoipFlagsCompatParam{
                        "generic_mmap", AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ,
                        AUDIO_OUTPUT_FLAG_MMAP_NOIRQ, false, "GenericMmap_MissingDirectFlag"},
                MmapVoipFlagsCompatParam{"generic_mmap",
                                         AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ,
                                         AUDIO_OUTPUT_FLAG_NONE, false, "GenericMmap_NoFlags"},
                MmapVoipFlagsCompatParam{"generic_mmap",
                                         AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ,
                                         AUDIO_OUTPUT_FLAG_DIRECT, false, "GenericMmap_DirectOnly"},
                MmapVoipFlagsCompatParam{"generic_mmap",
                                         AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ,
                                         AUDIO_OUTPUT_FLAG_VOIP_RX, false, "GenericMmap_VoipOnly"},
                MmapVoipFlagsCompatParam{"generic_mmap",
                                         AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ,
                                         AUDIO_OUTPUT_FLAG_VOIP_RX | AUDIO_OUTPUT_FLAG_DIRECT,
                                         false, "GenericMmap_VoipDirect"},
                MmapVoipFlagsCompatParam{"generic_mmap",
                                         AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ,
                                         AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ |
                                                 AUDIO_OUTPUT_FLAG_VOIP_RX,
                                         false, "GenericMmap_MmapAndVoipNoMatch"},
                MmapVoipFlagsCompatParam{"voip_mmap",
                                         AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ |
                                                 AUDIO_OUTPUT_FLAG_VOIP_RX,
                                         AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ |
                                                 AUDIO_OUTPUT_FLAG_VOIP_RX,
                                         true, "VoipMmap_ExactMmapAndVoipMatch"},
                MmapVoipFlagsCompatParam{"voip_mmap",
                                         AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ |
                                                 AUDIO_OUTPUT_FLAG_VOIP_RX,
                                         AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ,
                                         false, "VoipMmap_StandardMmapMatch"},
                MmapVoipFlagsCompatParam{"voip_mmap",
                                         AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ |
                                                 AUDIO_OUTPUT_FLAG_VOIP_RX,
                                         AUDIO_OUTPUT_FLAG_MMAP_NOIRQ, false,
                                         "VoipMmap_MissingDirectFlag"},
                MmapVoipFlagsCompatParam{"voip_mmap",
                                         AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ |
                                                 AUDIO_OUTPUT_FLAG_VOIP_RX,
                                         AUDIO_OUTPUT_FLAG_VOIP_RX, false,
                                         "VoipMmap_MissingMmapFlag"},
                MmapVoipFlagsCompatParam{"voip_mmap",
                                         AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ |
                                                 AUDIO_OUTPUT_FLAG_VOIP_RX,
                                         AUDIO_OUTPUT_FLAG_VOIP_RX | AUDIO_OUTPUT_FLAG_DIRECT,
                                         false, "VoipMmap_VoipDirectMissingMmap"},
                MmapVoipFlagsCompatParam{"standard_voip", AUDIO_OUTPUT_FLAG_VOIP_RX,
                                         AUDIO_OUTPUT_FLAG_VOIP_RX, true,
                                         "StandardVoip_ExactVoipMatch"},
                MmapVoipFlagsCompatParam{"standard_voip", AUDIO_OUTPUT_FLAG_VOIP_RX,
                                         AUDIO_OUTPUT_FLAG_MMAP_NOIRQ, false,
                                         "StandardVoip_MmapRequestNoMatch"},
                MmapVoipFlagsCompatParam{"standard_voip", AUDIO_OUTPUT_FLAG_VOIP_RX,
                                         AUDIO_OUTPUT_FLAG_VOIP_RX | AUDIO_OUTPUT_FLAG_DIRECT,
                                         false, "StandardVoip_DirectRequestedNoMatch"},
                MmapVoipFlagsCompatParam{"direct_voip",
                                         AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_VOIP_RX,
                                         AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_VOIP_RX, true,
                                         "DirectVoip_ExactDirectVoipMatch"},
                MmapVoipFlagsCompatParam{
                        "direct_voip", AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_VOIP_RX,
                        AUDIO_OUTPUT_FLAG_DIRECT, false, "DirectVoip_DirectOnlyMatch"},
                MmapVoipFlagsCompatParam{
                        "direct_voip", AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_VOIP_RX,
                        AUDIO_OUTPUT_FLAG_MMAP_NOIRQ, false, "DirectVoip_MmapRequestNoMatch"}),
        [](const ::testing::TestParamInfo<MmapVoipFlagsCompatParam>& info) {
            return info.param.testName;
        });

struct MmapVoipScoreParam {
    const char* profileName;
    audio_output_flags_t profileFlags;
    audio_output_flags_t requestedFlags;
    IOProfile::CompatibilityScore expectedScore;
    const char* testName;

    MmapVoipScoreParam(const char* name, uint32_t pFlags, uint32_t rFlags,
                       IOProfile::CompatibilityScore score, const char* tName)
        : profileName(name),
          profileFlags(static_cast<audio_output_flags_t>(pFlags)),
          requestedFlags(static_cast<audio_output_flags_t>(rFlags)),
          expectedScore(score),
          testName(tName) {}
};

class IOProfileMmapAndVoipCompatibilityScoreTest
    : public ::testing::TestWithParam<MmapVoipScoreParam> {};

TEST_P(IOProfileMmapAndVoipCompatibilityScoreTest, CheckCompatibilityScore) {
    const auto& param = GetParam();
    sp<DeviceDescriptor> speaker = new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER);
    DeviceVector devices;
    devices.add(speaker);

    sp<IOProfile> profile = new IOProfile(param.profileName, AUDIO_PORT_ROLE_SOURCE);
    profile->setFlags(param.profileFlags);
    profile->addSupportedDevice(speaker);
    profile->addAudioProfile(
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, AUDIO_CHANNEL_OUT_STEREO, 48000));

    EXPECT_EQ(param.expectedScore,
              profile->getCompatibilityScore(devices, 48000, nullptr, AUDIO_FORMAT_PCM_16_BIT,
                                             nullptr, AUDIO_CHANNEL_OUT_STEREO, nullptr,
                                             param.requestedFlags))
            << "Profile: " << param.profileName << ", ProfileFlags: 0x" << std::hex
            << param.profileFlags << ", RequestedFlags: 0x" << std::hex << param.requestedFlags;
}

INSTANTIATE_TEST_SUITE_P(
        IOProfileTest, IOProfileMmapAndVoipCompatibilityScoreTest,
        ::testing::Values(
                MmapVoipScoreParam{"generic_mmap",
                                   AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ,
                                   AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ,
                                   IOProfile::EXACT_MATCH, "GenericMmap_ExactMmapMatch"},
                MmapVoipScoreParam{"generic_mmap",
                                   AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ,
                                   AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ |
                                           AUDIO_OUTPUT_FLAG_VOIP_RX,
                                   IOProfile::NO_MATCH, "GenericMmap_MmapAndVoipNoMatch"},
                MmapVoipScoreParam{
                        "generic_mmap", AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ,
                        AUDIO_OUTPUT_FLAG_NONE, IOProfile::NO_MATCH, "GenericMmap_NoFlagsNoMatch"},
                MmapVoipScoreParam{"generic_mmap",
                                   AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ,
                                   AUDIO_OUTPUT_FLAG_VOIP_RX | AUDIO_OUTPUT_FLAG_DIRECT,
                                   IOProfile::NO_MATCH, "GenericMmap_VoipDirectNoMatch"},
                MmapVoipScoreParam{"voip_mmap",
                                   AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ |
                                           AUDIO_OUTPUT_FLAG_VOIP_RX,
                                   AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ |
                                           AUDIO_OUTPUT_FLAG_VOIP_RX,
                                   IOProfile::EXACT_MATCH, "VoipMmap_ExactMmapAndVoipMatch"},
                MmapVoipScoreParam{"voip_mmap",
                                   AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ |
                                           AUDIO_OUTPUT_FLAG_VOIP_RX,
                                   AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ,
                                   IOProfile::NO_MATCH, "VoipMmap_StandardMmapMatch"},
                MmapVoipScoreParam{"voip_mmap",
                                   AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ |
                                           AUDIO_OUTPUT_FLAG_VOIP_RX,
                                   AUDIO_OUTPUT_FLAG_NONE, IOProfile::NO_MATCH,
                                   "VoipMmap_NoFlagsNoMatch"},
                MmapVoipScoreParam{"voip_mmap",
                                   AUDIO_OUTPUT_FLAG_DIRECT | AUDIO_OUTPUT_FLAG_MMAP_NOIRQ |
                                           AUDIO_OUTPUT_FLAG_VOIP_RX,
                                   AUDIO_OUTPUT_FLAG_VOIP_RX | AUDIO_OUTPUT_FLAG_DIRECT,
                                   IOProfile::NO_MATCH, "VoipMmap_VoipDirectNoMatch"}),
        [](const ::testing::TestParamInfo<MmapVoipScoreParam>& info) {
            return info.param.testName;
        });

TEST(IOProfileTest, RoutableDevicesManagement) {
    sp<IOProfile> profile = new IOProfile("test_profile", AUDIO_PORT_ROLE_SOURCE);
    EXPECT_FALSE(profile->hasRoutableDevices());

    sp<DeviceDescriptor> device1 = new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER);
    sp<DeviceDescriptor> device2 = new DeviceDescriptor(AUDIO_DEVICE_OUT_WIRED_HEADSET);

    profile->addRoutableDevice(device1);
    EXPECT_TRUE(profile->hasRoutableDevices());
    EXPECT_EQ(1u, profile->getRoutableDevices().size());
    EXPECT_TRUE(profile->getRoutableDevices().contains(device1));

    profile->addRoutableDevice(device2);
    EXPECT_EQ(2u, profile->getRoutableDevices().size());

    profile->removeRoutableDevice(device1);
    EXPECT_EQ(1u, profile->getRoutableDevices().size());
    EXPECT_FALSE(profile->getRoutableDevices().contains(device1));
    EXPECT_TRUE(profile->getRoutableDevices().contains(device2));

    // Test setRoutableDevices
    DeviceVector devices;
    devices.add(device1);
    profile->setRoutableDevices(devices);
    EXPECT_EQ(1u, profile->getRoutableDevices().size());
    EXPECT_TRUE(profile->getRoutableDevices().contains(device1));
    EXPECT_FALSE(profile->getRoutableDevices().contains(device2));

    profile->clearRoutableDevices();
    EXPECT_FALSE(profile->hasRoutableDevices());
    EXPECT_EQ(0u, profile->getRoutableDevices().size());
}

TEST(IOProfileTest, SupportsDeviceTypes) {
    sp<IOProfile> profile = new IOProfile("test_profile", AUDIO_PORT_ROLE_SOURCE);
    sp<DeviceDescriptor> speaker = new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER, "Speaker");
    profile->addSupportedDevice(speaker);

    // Speaker is supported
    EXPECT_TRUE(profile->supportsDeviceTypes(DeviceTypeSet({AUDIO_DEVICE_OUT_SPEAKER})));
    // Earpiece is not supported
    EXPECT_FALSE(profile->supportsDeviceTypes(DeviceTypeSet({AUDIO_DEVICE_OUT_EARPIECE})));

    // Test with input device (should ignore encoding capability check)
    sp<IOProfile> profileInput = new IOProfile("input_profile", AUDIO_PORT_ROLE_SINK);
    sp<DeviceDescriptor> mic = new DeviceDescriptor(AUDIO_DEVICE_IN_BUILTIN_MIC, "Mic");
    profileInput->addSupportedDevice(mic);
    EXPECT_TRUE(profileInput->supportsDeviceTypes(DeviceTypeSet({AUDIO_DEVICE_IN_BUILTIN_MIC})));

    // Test with encoding device
    sp<IOProfile> profileA2dp = new IOProfile("a2dp_profile", AUDIO_PORT_ROLE_SOURCE);
    FormatVector formats = {AUDIO_FORMAT_APTX};
    sp<DeviceDescriptor> a2dp =
            new DeviceDescriptor(AUDIO_DEVICE_OUT_BLUETOOTH_A2DP, "A2DP", formats);
    profileA2dp->addSupportedDevice(a2dp);

    // A2DP has encoded formats, but current is DEFAULT, and it has encoding capability.
    // hasCurrentEncodedFormat should return false.
    // So supportsDeviceTypes should return false.
    EXPECT_FALSE(
            profileA2dp->supportsDeviceTypes(DeviceTypeSet({AUDIO_DEVICE_OUT_BLUETOOTH_A2DP})));

    // Set current encoded format
    a2dp->setEncodedFormat(AUDIO_FORMAT_APTX);
    // Now it should return true.
    EXPECT_TRUE(profileA2dp->supportsDeviceTypes(DeviceTypeSet({AUDIO_DEVICE_OUT_BLUETOOTH_A2DP})));
}

TEST(IOProfileTest, GetTag) {
    sp<IOProfile> profile = new IOProfile("test_profile", AUDIO_PORT_ROLE_SOURCE);
    sp<DeviceDescriptor> speaker = new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER, "SpeakerTag");
    profile->addSupportedDevice(speaker);

    EXPECT_EQ("SpeakerTag", profile->getTag(DeviceTypeSet({AUDIO_DEVICE_OUT_SPEAKER})));
    EXPECT_EQ("", profile->getTag(DeviceTypeSet({AUDIO_DEVICE_OUT_EARPIECE})));
}

TEST(IOProfileTest, DevicesSupportEncodedFormats) {
    sp<IOProfile> profile = new IOProfile("test_profile", AUDIO_PORT_ROLE_SOURCE);

    // Empty deviceTypes should return true
    EXPECT_TRUE(profile->devicesSupportEncodedFormats(DeviceTypeSet({})));

    sp<DeviceDescriptor> speaker = new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER, "Speaker");
    profile->addSupportedDevice(speaker);

    // Speaker is non-encoding, so it supports encoded formats (always true for non-encoding)
    EXPECT_TRUE(profile->devicesSupportEncodedFormats(DeviceTypeSet({AUDIO_DEVICE_OUT_SPEAKER})));

    // A2DP is encoding
    FormatVector formats = {AUDIO_FORMAT_APTX};
    sp<DeviceDescriptor> a2dp =
            new DeviceDescriptor(AUDIO_DEVICE_OUT_BLUETOOTH_A2DP, "A2DP", formats);
    profile->addSupportedDevice(a2dp);

    // A2DP has formats but current is DEFAULT -> false
    EXPECT_FALSE(profile->devicesSupportEncodedFormats(
            DeviceTypeSet({AUDIO_DEVICE_OUT_BLUETOOTH_A2DP})));

    // Set current format
    a2dp->setEncodedFormat(AUDIO_FORMAT_APTX);
    EXPECT_TRUE(profile->devicesSupportEncodedFormats(
            DeviceTypeSet({AUDIO_DEVICE_OUT_BLUETOOTH_A2DP})));
}

TEST(IOProfileTest, ContainsSingleDeviceSupportingEncodedFormats) {
    sp<IOProfile> profile = new IOProfile("test_profile", AUDIO_PORT_ROLE_SOURCE);

    EXPECT_FALSE(profile->containsSingleDeviceSupportingEncodedFormats(nullptr));

    sp<DeviceDescriptor> speaker = new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER, "Speaker");
    // Not yet supported
    EXPECT_FALSE(profile->containsSingleDeviceSupportingEncodedFormats(speaker));

    profile->addSupportedDevice(speaker);
    // Speaker is non-encoding -> hasCurrentEncodedFormat is true -> should return true
    EXPECT_TRUE(profile->containsSingleDeviceSupportingEncodedFormats(speaker));

    // A2DP
    FormatVector formats = {AUDIO_FORMAT_APTX};
    sp<DeviceDescriptor> a2dp =
            new DeviceDescriptor(AUDIO_DEVICE_OUT_BLUETOOTH_A2DP, "A2DP", formats);
    profile->addSupportedDevice(a2dp);

    // A2DP supported but no current format -> false
    EXPECT_FALSE(profile->containsSingleDeviceSupportingEncodedFormats(a2dp));

    a2dp->setEncodedFormat(AUDIO_FORMAT_APTX);
    // Now true
    EXPECT_TRUE(profile->containsSingleDeviceSupportingEncodedFormats(a2dp));

    // Add another A2DP device with different address
    sp<DeviceDescriptor> a2dp2 =
            new DeviceDescriptor(AUDIO_DEVICE_OUT_BLUETOOTH_A2DP, "A2DP2", "address2", formats);
    profile->addSupportedDevice(a2dp2);
    a2dp2->setEncodedFormat(AUDIO_FORMAT_APTX);

    // Both are supported and have encoded format.
    // If we check a2dp, it should still return true because it only matches itself.
    EXPECT_TRUE(profile->containsSingleDeviceSupportingEncodedFormats(a2dp));
    EXPECT_TRUE(profile->containsSingleDeviceSupportingEncodedFormats(a2dp2));
}

TEST(IOProfileTest, SetSupportedDevices) {
    sp<IOProfile> profile = new IOProfile("test_profile", AUDIO_PORT_ROLE_SOURCE);
    sp<DeviceDescriptor> speaker = new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER);
    sp<DeviceDescriptor> headset = new DeviceDescriptor(AUDIO_DEVICE_OUT_WIRED_HEADSET);

    DeviceVector devices;
    devices.add(speaker);
    devices.add(headset);

    profile->setSupportedDevices(devices);
    EXPECT_EQ(2u, profile->getSupportedDevices().size());
    EXPECT_TRUE(profile->getSupportedDevices().contains(speaker));
    EXPECT_TRUE(profile->getSupportedDevices().contains(headset));
}

TEST(IOProfileTest, AddSupportedRoutableDevice) {
    sp<IOProfile> profile = new IOProfile("test_profile", AUDIO_PORT_ROLE_SOURCE);
    sp<DeviceDescriptor> speaker = new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER);

    profile->addSupportedRoutableDevice(speaker);
    EXPECT_TRUE(profile->getSupportedDevices().contains(speaker));
    EXPECT_TRUE(profile->getRoutableDevices().contains(speaker));
}

TEST(IOProfileTest, ToSupportedMixerAttributes) {
    sp<IOProfile> profile = new IOProfile("test_profile", AUDIO_PORT_ROLE_SOURCE);

    std::vector<audio_mixer_attributes_t> mixerAttributes;

    // 1. No dynamic profile -> should return empty attributes
    profile->toSupportedMixerAttributes(&mixerAttributes);
    EXPECT_TRUE(mixerAttributes.empty());

    // 2. Add a non-dynamic profile
    sp<AudioProfile> nonDynamicProfile =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, AUDIO_CHANNEL_OUT_STEREO, 44100);
    profile->addAudioProfile(nonDynamicProfile);

    profile->toSupportedMixerAttributes(&mixerAttributes);
    EXPECT_TRUE(mixerAttributes.empty());  // Still empty because not dynamic

    // 3. Make it dynamic (e.g. dynamic channels)
    nonDynamicProfile->setDynamicChannels(true);

    profile->toSupportedMixerAttributes(&mixerAttributes);
    EXPECT_FALSE(mixerAttributes.empty());
    EXPECT_EQ(1u, mixerAttributes.size());
    EXPECT_EQ(44100u, mixerAttributes[0].config.sample_rate);
    EXPECT_EQ(AUDIO_CHANNEL_OUT_STEREO, mixerAttributes[0].config.channel_mask);
    EXPECT_EQ(AUDIO_FORMAT_PCM_16_BIT, mixerAttributes[0].config.format);
    EXPECT_EQ(AUDIO_MIXER_BEHAVIOR_DEFAULT, mixerAttributes[0].mixer_behavior);
}

TEST(IOProfileTest, InputOutputProfileHelpers) {
    sp<InputProfile> inputProfile = new InputProfile("input");
    EXPECT_EQ(AUDIO_PORT_ROLE_SINK, inputProfile->getRole());

    sp<OutputProfile> outputProfile = new OutputProfile("output");
    EXPECT_EQ(AUDIO_PORT_ROLE_SOURCE, outputProfile->getRole());
}

TEST(IOProfileTest, ReadFromParcelable) {
    // Create source profile with some specific settings
    sp<IOProfile> srcProfile = new IOProfile("src_profile", AUDIO_PORT_ROLE_SOURCE);
    srcProfile->setFlags(AUDIO_OUTPUT_FLAG_BIT_PERFECT);
    srcProfile->maxOpenCount = 3;
    srcProfile->maxActiveCount = 2;

    // Write to parcelable
    media::AudioPortFw parcelable;
    ASSERT_EQ(OK, srcProfile->writeToParcelable(&parcelable));

    // Create destination profile
    sp<IOProfile> dstProfile = new IOProfile("dst_profile", AUDIO_PORT_ROLE_SOURCE);

    // Read from parcelable
    ASSERT_EQ(OK, dstProfile->readFromParcelable(parcelable));

    // Verify settings are restored
    EXPECT_EQ("src_profile", dstProfile->getName());
    EXPECT_EQ(AUDIO_OUTPUT_FLAG_BIT_PERFECT, dstProfile->getFlags());
    EXPECT_EQ(3u, dstProfile->maxOpenCount);
    EXPECT_EQ(2u, dstProfile->maxActiveCount);

    // Verify mixer behaviors are refreshed
    const auto& mixerBehaviors = dstProfile->getMixerBehaviors();
    EXPECT_TRUE(mixerBehaviors.count(AUDIO_MIXER_BEHAVIOR_DEFAULT) > 0);
    EXPECT_TRUE(mixerBehaviors.count(AUDIO_MIXER_BEHAVIOR_BIT_PERFECT) > 0);
}

TEST(IOProfileTest, ImportAudioPort) {
    sp<IOProfile> profile = new IOProfile("test_profile", AUDIO_PORT_ROLE_SOURCE);

    // 1. Initially empty profiles
    EXPECT_TRUE(profile->getAudioProfiles().empty());

    // Setup audio_port_v7
    struct audio_port_v7 port;
    memset(&port, 0, sizeof(struct audio_port_v7));
    port.num_audio_profiles = 2;

    // Profile 1: PCM 16 bit, Stereo, 48000
    port.audio_profiles[0].format = AUDIO_FORMAT_PCM_16_BIT;
    port.audio_profiles[0].num_sample_rates = 1;
    port.audio_profiles[0].sample_rates[0] = 48000;
    port.audio_profiles[0].num_channel_masks = 1;
    port.audio_profiles[0].channel_masks[0] = AUDIO_CHANNEL_OUT_STEREO;

    // Profile 2: PCM 24 bit, 5.1, 96000
    port.audio_profiles[1].format = AUDIO_FORMAT_PCM_24_BIT_PACKED;
    port.audio_profiles[1].num_sample_rates = 1;
    port.audio_profiles[1].sample_rates[0] = 96000;
    port.audio_profiles[1].num_channel_masks = 1;
    port.audio_profiles[1].channel_masks[0] = AUDIO_CHANNEL_OUT_5POINT1;

    // Scenario A: Profile does NOT have dynamic format, and doesn't support these formats.
    // Import should do nothing.
    profile->importAudioPort(port);
    EXPECT_TRUE(profile->getAudioProfiles().empty());

    // Scenario B: Profile supports PCM 16 bit (non-dynamic format)
    sp<AudioProfile> supportedProfile =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{}, SampleRateSet{});
    profile->addAudioProfile(supportedProfile);

    profile->importAudioPort(port);
    EXPECT_NE(nullptr,
              profile->getAudioProfiles().getFirstValidProfileFor(AUDIO_FORMAT_PCM_16_BIT).get());
    sp<AudioProfile> ap =
            profile->getAudioProfiles().getFirstValidProfileFor(AUDIO_FORMAT_PCM_16_BIT);
    ASSERT_NE(nullptr, ap.get());
    EXPECT_TRUE(ap->supportsChannels(AUDIO_CHANNEL_OUT_STEREO));
    EXPECT_TRUE(ap->supportsRate(48000));

    // Scenario C: Profile has dynamic format.
    // It should import everything.
    sp<IOProfile> dynamicProfile = new IOProfile("dynamic_profile", AUDIO_PORT_ROLE_SOURCE);
    sp<AudioProfile> dp = AudioProfile::createFullDynamic();
    dynamicProfile->addAudioProfile(dp);

    dynamicProfile->importAudioPort(port);
    EXPECT_NE(nullptr, dynamicProfile->getAudioProfiles()
                               .getFirstValidProfileFor(AUDIO_FORMAT_PCM_16_BIT)
                               .get());
    EXPECT_NE(nullptr, dynamicProfile->getAudioProfiles()
                               .getFirstValidProfileFor(AUDIO_FORMAT_PCM_24_BIT_PACKED)
                               .get());
}
