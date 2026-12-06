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

#include <binder/Binder.h>
#include <gtest/gtest.h>
#include <media/PolicyAidlConversion.h>

using namespace android;
using namespace android::aidl_utils;

using media::AudioMixCallbackFlag;
using media::AudioMixerBehavior;
using media::AudioMixRouteFlag;
using media::AudioMixType;
using media::AudioOffloadMode;
using media::AudioPolicyDeviceState;
using media::AudioPolicyForcedConfig;
using media::AudioPolicyForceUse;
using media::DeviceRole;

// Provide value printers for types generated from AIDL
namespace android::media {
#define DEFINE_PRINTING_TEMPLATES()                                                               \
    template <typename P>                                                                         \
    std::enable_if_t<std::is_base_of_v<::android::Parcelable, P>, std::ostream&> operator<<(      \
            std::ostream& os, const P& p) {                                                       \
        return os << p.toString();                                                                \
    }                                                                                             \
    template <typename E>                                                                         \
    std::enable_if_t<std::is_enum_v<E>, std::ostream&> operator<<(std::ostream& os, const E& e) { \
        return os << toString(e);                                                                 \
    }
DEFINE_PRINTING_TEMPLATES();
#undef DEFINE_PRINTING_TEMPLATES
}  // namespace android::media

bool operator==(const audio_mixer_attributes& lhs, const audio_mixer_attributes& rhs) {
    return lhs.mixer_behavior == rhs.mixer_behavior &&
           lhs.config.sample_rate == rhs.config.sample_rate &&
           lhs.config.channel_mask == rhs.config.channel_mask &&
           lhs.config.format == rhs.config.format;
}

inline std::ostream& operator<<(std::ostream& os, const audio_mixer_attributes& attr) {
    os << "audio_mixer_attributes{mixer_behavior: " << attr.mixer_behavior
       << ", config: {sample_rate: " << attr.config.sample_rate
       << ", channel_mask: " << attr.config.channel_mask << ", format: " << attr.config.format
       << "}}";
    return os;
}

template <typename T>
class ConversionTest : public ::testing::TestWithParam<T> {};

// AudioPolicyForceUse Tests
using AudioPolicyForceUseParam = std::pair<audio_policy_force_use_t, AudioPolicyForceUse>;
class AudioPolicyForceUseTest : public ConversionTest<AudioPolicyForceUseParam> {};

TEST_P(AudioPolicyForceUseTest, Legacy2Aidl) {
    auto [legacy, aidl] = GetParam();
    auto result = legacy2aidl_audio_policy_force_use_t_AudioPolicyForceUse(legacy);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), aidl);
}

TEST_P(AudioPolicyForceUseTest, Aidl2Legacy) {
    auto [legacy, aidl] = GetParam();
    auto result = aidl2legacy_AudioPolicyForceUse_audio_policy_force_use_t(aidl);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), legacy);
}

INSTANTIATE_TEST_SUITE_P(
        PolicyAidlConversion, AudioPolicyForceUseTest,
        ::testing::Values(
                std::make_pair(AUDIO_POLICY_FORCE_FOR_COMMUNICATION,
                               AudioPolicyForceUse::COMMUNICATION),
                std::make_pair(AUDIO_POLICY_FORCE_FOR_MEDIA, AudioPolicyForceUse::MEDIA),
                std::make_pair(AUDIO_POLICY_FORCE_FOR_RECORD, AudioPolicyForceUse::RECORD),
                std::make_pair(AUDIO_POLICY_FORCE_FOR_DOCK, AudioPolicyForceUse::DOCK),
                std::make_pair(AUDIO_POLICY_FORCE_FOR_SYSTEM, AudioPolicyForceUse::SYSTEM),
                std::make_pair(AUDIO_POLICY_FORCE_FOR_HDMI_SYSTEM_AUDIO,
                               AudioPolicyForceUse::HDMI_SYSTEM_AUDIO),
                std::make_pair(AUDIO_POLICY_FORCE_FOR_ENCODED_SURROUND,
                               AudioPolicyForceUse::ENCODED_SURROUND),
                std::make_pair(AUDIO_POLICY_FORCE_FOR_VIBRATE_RINGING,
                               AudioPolicyForceUse::VIBRATE_RINGING)));

// AudioPolicyForcedConfig Tests
using AudioPolicyForcedConfigParam = std::pair<audio_policy_forced_cfg_t, AudioPolicyForcedConfig>;
class AudioPolicyForcedConfigTest : public ConversionTest<AudioPolicyForcedConfigParam> {};

TEST_P(AudioPolicyForcedConfigTest, Legacy2Aidl) {
    auto [legacy, aidl] = GetParam();
    auto result = legacy2aidl_audio_policy_forced_cfg_t_AudioPolicyForcedConfig(legacy);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), aidl);
}

TEST_P(AudioPolicyForcedConfigTest, Aidl2Legacy) {
    auto [legacy, aidl] = GetParam();
    auto result = aidl2legacy_AudioPolicyForcedConfig_audio_policy_forced_cfg_t(aidl);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), legacy);
}

INSTANTIATE_TEST_SUITE_P(
        PolicyAidlConversion, AudioPolicyForcedConfigTest,
        ::testing::Values(
                std::make_pair(AUDIO_POLICY_FORCE_NONE, AudioPolicyForcedConfig::NONE),
                std::make_pair(AUDIO_POLICY_FORCE_SPEAKER, AudioPolicyForcedConfig::SPEAKER),
                std::make_pair(AUDIO_POLICY_FORCE_HEADPHONES, AudioPolicyForcedConfig::HEADPHONES),
                std::make_pair(AUDIO_POLICY_FORCE_BT_SCO, AudioPolicyForcedConfig::BT_SCO),
                std::make_pair(AUDIO_POLICY_FORCE_BT_A2DP, AudioPolicyForcedConfig::BT_A2DP),
                std::make_pair(AUDIO_POLICY_FORCE_WIRED_ACCESSORY,
                               AudioPolicyForcedConfig::WIRED_ACCESSORY),
                std::make_pair(AUDIO_POLICY_FORCE_BT_CAR_DOCK,
                               AudioPolicyForcedConfig::BT_CAR_DOCK),
                std::make_pair(AUDIO_POLICY_FORCE_BT_DESK_DOCK,
                               AudioPolicyForcedConfig::BT_DESK_DOCK),
                std::make_pair(AUDIO_POLICY_FORCE_ANALOG_DOCK,
                               AudioPolicyForcedConfig::ANALOG_DOCK),
                std::make_pair(AUDIO_POLICY_FORCE_DIGITAL_DOCK,
                               AudioPolicyForcedConfig::DIGITAL_DOCK),
                std::make_pair(AUDIO_POLICY_FORCE_NO_BT_A2DP, AudioPolicyForcedConfig::NO_BT_A2DP),
                std::make_pair(AUDIO_POLICY_FORCE_SYSTEM_ENFORCED,
                               AudioPolicyForcedConfig::SYSTEM_ENFORCED),
                std::make_pair(AUDIO_POLICY_FORCE_HDMI_SYSTEM_AUDIO_ENFORCED,
                               AudioPolicyForcedConfig::HDMI_SYSTEM_AUDIO_ENFORCED),
                std::make_pair(AUDIO_POLICY_FORCE_ENCODED_SURROUND_NEVER,
                               AudioPolicyForcedConfig::ENCODED_SURROUND_NEVER),
                std::make_pair(AUDIO_POLICY_FORCE_ENCODED_SURROUND_ALWAYS,
                               AudioPolicyForcedConfig::ENCODED_SURROUND_ALWAYS),
                std::make_pair(AUDIO_POLICY_FORCE_ENCODED_SURROUND_MANUAL,
                               AudioPolicyForcedConfig::ENCODED_SURROUND_MANUAL),
                std::make_pair(AUDIO_POLICY_FORCE_BT_BLE, AudioPolicyForcedConfig::BT_BLE),
                std::make_pair(AUDIO_POLICY_FORCE_BT_ASHA, AudioPolicyForcedConfig::BT_ASHA)));

// AudioPolicyDeviceState Tests
using AudioPolicyDeviceStateParam = std::pair<audio_policy_dev_state_t, AudioPolicyDeviceState>;
class AudioPolicyDeviceStateTest : public ConversionTest<AudioPolicyDeviceStateParam> {};

TEST_P(AudioPolicyDeviceStateTest, Legacy2Aidl) {
    auto [legacy, aidl] = GetParam();
    auto result = legacy2aidl_audio_policy_dev_state_t_AudioPolicyDeviceState(legacy);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), aidl);
}

TEST_P(AudioPolicyDeviceStateTest, Aidl2Legacy) {
    auto [legacy, aidl] = GetParam();
    auto result = aidl2legacy_AudioPolicyDeviceState_audio_policy_dev_state_t(aidl);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), legacy);
}

INSTANTIATE_TEST_SUITE_P(PolicyAidlConversion, AudioPolicyDeviceStateTest,
                         ::testing::Values(std::make_pair(AUDIO_POLICY_DEVICE_STATE_UNAVAILABLE,
                                                          AudioPolicyDeviceState::UNAVAILABLE),
                                           std::make_pair(AUDIO_POLICY_DEVICE_STATE_AVAILABLE,
                                                          AudioPolicyDeviceState::AVAILABLE)));

// AudioMixType Tests
using AudioMixTypeParam = std::pair<uint32_t, AudioMixType>;
class AudioMixTypeTest : public ConversionTest<AudioMixTypeParam> {};

TEST_P(AudioMixTypeTest, Legacy2Aidl) {
    auto [legacy, aidl] = GetParam();
    auto result = legacy2aidl_uint32_t_AudioMixType(legacy);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), aidl);
}

TEST_P(AudioMixTypeTest, Aidl2Legacy) {
    auto [legacy, aidl] = GetParam();
    auto result = aidl2legacy_AudioMixType_uint32_t(aidl);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), legacy);
}

INSTANTIATE_TEST_SUITE_P(PolicyAidlConversion, AudioMixTypeTest,
                         ::testing::Values(std::make_pair(MIX_TYPE_PLAYERS, AudioMixType::PLAYERS),
                                           std::make_pair(MIX_TYPE_RECORDERS,
                                                          AudioMixType::RECORDERS)));

// AudioMixCallbackFlag Tests (Single)
using AudioMixCallbackFlagParam = std::pair<uint32_t, AudioMixCallbackFlag>;
class AudioMixCallbackFlagTest : public ConversionTest<AudioMixCallbackFlagParam> {};

TEST_P(AudioMixCallbackFlagTest, Legacy2Aidl) {
    auto [legacy, aidl] = GetParam();
    auto result = legacy2aidl_uint32_t_AudioMixCallbackFlag(legacy);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), aidl);
}

TEST_P(AudioMixCallbackFlagTest, Aidl2Legacy) {
    auto [legacy, aidl] = GetParam();
    auto result = aidl2legacy_AudioMixCallbackFlag_uint32_t(aidl);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), legacy);
}

INSTANTIATE_TEST_SUITE_P(PolicyAidlConversion, AudioMixCallbackFlagTest,
                         ::testing::Values(std::make_pair(AudioMix::kCbFlagNotifyActivity,
                                                          AudioMixCallbackFlag::NOTIFY_ACTIVITY)));

// AudioMixCallbackFlag Mask Tests
using AudioMixCallbackFlagMaskParam = std::pair<uint32_t, int32_t>;
class AudioMixCallbackFlagMaskTest : public ConversionTest<AudioMixCallbackFlagMaskParam> {};

TEST_P(AudioMixCallbackFlagMaskTest, Legacy2Aidl) {
    auto [legacy, aidl] = GetParam();
    auto result = legacy2aidl_uint32_t_AudioMixCallbackFlag_mask(legacy);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), aidl);
}

TEST_P(AudioMixCallbackFlagMaskTest, Aidl2Legacy) {
    auto [legacy, aidl] = GetParam();
    auto result = aidl2legacy_AudioMixCallbackFlag_uint32_t_mask(aidl);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), legacy);
}

INSTANTIATE_TEST_SUITE_P(
        PolicyAidlConversion, AudioMixCallbackFlagMaskTest,
        ::testing::Values(
                std::make_pair(0, 0),
                std::make_pair(AudioMix::kCbFlagNotifyActivity,
                               1 << static_cast<int32_t>(AudioMixCallbackFlag::NOTIFY_ACTIVITY))));

// AudioMixRouteFlag Tests (Single)
using AudioMixRouteFlagParam = std::pair<uint32_t, AudioMixRouteFlag>;
class AudioMixRouteFlagTest : public ConversionTest<AudioMixRouteFlagParam> {};

TEST_P(AudioMixRouteFlagTest, Legacy2Aidl) {
    auto [legacy, aidl] = GetParam();
    auto result = legacy2aidl_uint32_t_AudioMixRouteFlag(legacy);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), aidl);
}

TEST_P(AudioMixRouteFlagTest, Aidl2Legacy) {
    auto [legacy, aidl] = GetParam();
    auto result = aidl2legacy_AudioMixRouteFlag_uint32_t(aidl);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), legacy);
}

INSTANTIATE_TEST_SUITE_P(
        PolicyAidlConversion, AudioMixRouteFlagTest,
        ::testing::Values(std::make_pair(MIX_ROUTE_FLAG_RENDER, AudioMixRouteFlag::RENDER),
                          std::make_pair(MIX_ROUTE_FLAG_LOOP_BACK, AudioMixRouteFlag::LOOP_BACK)));

// AudioMixRouteFlag Mask Tests
using AudioMixRouteFlagMaskParam = std::pair<uint32_t, int32_t>;
class AudioMixRouteFlagMaskTest : public ConversionTest<AudioMixRouteFlagMaskParam> {};

TEST_P(AudioMixRouteFlagMaskTest, Legacy2Aidl) {
    auto [legacy, aidl] = GetParam();
    auto result = legacy2aidl_uint32_t_AudioMixRouteFlag_mask(legacy);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), aidl);
}

TEST_P(AudioMixRouteFlagMaskTest, Aidl2Legacy) {
    auto [legacy, aidl] = GetParam();
    auto result = aidl2legacy_AudioMixRouteFlag_uint32_t_mask(aidl);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), legacy);
}

INSTANTIATE_TEST_SUITE_P(
        PolicyAidlConversion, AudioMixRouteFlagMaskTest,
        ::testing::Values(
                std::make_pair(0, 0),
                std::make_pair(MIX_ROUTE_FLAG_RENDER,
                               1 << static_cast<int32_t>(AudioMixRouteFlag::RENDER)),
                std::make_pair(MIX_ROUTE_FLAG_LOOP_BACK,
                               1 << static_cast<int32_t>(AudioMixRouteFlag::LOOP_BACK)),
                std::make_pair(MIX_ROUTE_FLAG_LOOP_BACK_AND_RENDER,
                               (1 << static_cast<int32_t>(AudioMixRouteFlag::RENDER)) |
                                       (1 << static_cast<int32_t>(AudioMixRouteFlag::LOOP_BACK)))));

// ProductStrategy Tests
using ProductStrategyParam = std::pair<product_strategy_t, int32_t>;
class ProductStrategyTest : public ConversionTest<ProductStrategyParam> {};

TEST_P(ProductStrategyTest, Legacy2Aidl) {
    auto [legacy, aidl] = GetParam();
    auto result = legacy2aidl_product_strategy_t_int32_t(legacy);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), aidl);
}

TEST_P(ProductStrategyTest, Aidl2Legacy) {
    auto [legacy, aidl] = GetParam();
    auto result = aidl2legacy_int32_t_product_strategy_t(aidl);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), legacy);
}

INSTANTIATE_TEST_SUITE_P(PolicyAidlConversion, ProductStrategyTest,
                         ::testing::Values(std::make_pair(static_cast<product_strategy_t>(0), 0),
                                           std::make_pair(static_cast<product_strategy_t>(1), 1),
                                           std::make_pair(static_cast<product_strategy_t>(999),
                                                          999)));

// DeviceRole Tests
using DeviceRoleParam = std::pair<device_role_t, DeviceRole>;
class DeviceRoleTest : public ConversionTest<DeviceRoleParam> {};

TEST_P(DeviceRoleTest, Legacy2Aidl) {
    auto [legacy, aidl] = GetParam();
    auto result = legacy2aidl_device_role_t_DeviceRole(legacy);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), aidl);
}

TEST_P(DeviceRoleTest, Aidl2Legacy) {
    auto [legacy, aidl] = GetParam();
    auto result = aidl2legacy_DeviceRole_device_role_t(aidl);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), legacy);
}

INSTANTIATE_TEST_SUITE_P(
        PolicyAidlConversion, DeviceRoleTest,
        ::testing::Values(std::make_pair(DEVICE_ROLE_NONE, DeviceRole::NONE),
                          std::make_pair(DEVICE_ROLE_PREFERRED, DeviceRole::PREFERRED),
                          std::make_pair(DEVICE_ROLE_DISABLED, DeviceRole::DISABLED)));

// AudioOffloadMode Tests
using AudioOffloadModeParam = std::pair<audio_offload_mode_t, AudioOffloadMode>;
class AudioOffloadModeTest : public ConversionTest<AudioOffloadModeParam> {};

TEST_P(AudioOffloadModeTest, Legacy2Aidl) {
    auto [legacy, aidl] = GetParam();
    auto result = legacy2aidl_audio_offload_mode_t_AudioOffloadMode(legacy);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), aidl);
}

TEST_P(AudioOffloadModeTest, Aidl2Legacy) {
    auto [legacy, aidl] = GetParam();
    auto result = aidl2legacy_AudioOffloadMode_audio_offload_mode_t(aidl);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), legacy);
}

INSTANTIATE_TEST_SUITE_P(PolicyAidlConversion, AudioOffloadModeTest,
                         ::testing::Values(std::make_pair(AUDIO_OFFLOAD_NOT_SUPPORTED,
                                                          AudioOffloadMode::NOT_SUPPORTED),
                                           std::make_pair(AUDIO_OFFLOAD_SUPPORTED,
                                                          AudioOffloadMode::SUPPORTED),
                                           std::make_pair(AUDIO_OFFLOAD_GAPLESS_SUPPORTED,
                                                          AudioOffloadMode::GAPLESS_SUPPORTED)));

// AudioMixerBehavior Tests
using AudioMixerBehaviorParam = std::pair<audio_mixer_behavior_t, AudioMixerBehavior>;
class AudioMixerBehaviorTest : public ConversionTest<AudioMixerBehaviorParam> {};

TEST_P(AudioMixerBehaviorTest, Legacy2Aidl) {
    auto [legacy, aidl] = GetParam();
    auto result = legacy2aidl_audio_mixer_behavior_t_AudioMixerBehavior(legacy);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), aidl);
}

TEST_P(AudioMixerBehaviorTest, Aidl2Legacy) {
    auto [legacy, aidl] = GetParam();
    auto result = aidl2legacy_AudioMixerBehavior_audio_mixer_behavior_t(aidl);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), legacy);
}

INSTANTIATE_TEST_SUITE_P(
        PolicyAidlConversion, AudioMixerBehaviorTest,
        ::testing::Values(std::make_pair(AUDIO_MIXER_BEHAVIOR_INVALID, AudioMixerBehavior::INVALID),
                          std::make_pair(AUDIO_MIXER_BEHAVIOR_DEFAULT, AudioMixerBehavior::DEFAULT),
                          std::make_pair(AUDIO_MIXER_BEHAVIOR_BIT_PERFECT,
                                         AudioMixerBehavior::BIT_PERFECT)));

// Helpers for test construction
namespace {

media::audio::common::AudioFormatDescription makeAidlFormatDescription(
        media::audio::common::AudioFormatType type, media::audio::common::PcmType pcm) {
    media::audio::common::AudioFormatDescription desc;
    desc.type = type;
    desc.pcm = pcm;
    return desc;
}

media::audio::common::AudioFormatDescription makeAidlFormatDescription(
        media::audio::common::AudioFormatType type, const std::string& encoding) {
    media::audio::common::AudioFormatDescription desc;
    desc.type = type;
    desc.encoding = encoding;
    return desc;
}

AudioMixMatchCriterion createLegacyCriterion(uint32_t rule, audio_usage_t usage) {
    AudioMixMatchCriterion c;
    c.mRule = rule;
    c.mValue.mUsage = usage;
    return c;
}

AudioMixMatchCriterion createLegacyCriterion(uint32_t rule, audio_source_t source) {
    AudioMixMatchCriterion c;
    c.mRule = rule;
    c.mValue.mSource = source;
    return c;
}

AudioMixMatchCriterion createLegacyCriterionUid(uint32_t rule, uid_t uid) {
    AudioMixMatchCriterion c;
    c.mRule = rule;
    c.mValue.mUid = uid;
    return c;
}

AudioMixMatchCriterion createLegacyCriterionUserId(uint32_t rule, int userId) {
    AudioMixMatchCriterion c;
    c.mRule = rule;
    c.mValue.mUserId = userId;
    return c;
}

AudioMixMatchCriterion createLegacyCriterionSession(uint32_t rule, audio_session_t session) {
    AudioMixMatchCriterion c;
    c.mRule = rule;
    c.mValue.mAudioSessionId = session;
    return c;
}

template <media::AudioMixMatchCriterionValue::Tag tag, typename T>
media::AudioMixMatchCriterion createAidlCriterion(bool invert, T val) {
    media::AudioMixMatchCriterion c;
    c.invert = invert;
    c.value.set<tag>(val);
    return c;
}

audio_mixer_attributes_t createLegacyMixerAttributes(uint32_t sampleRate,
                                                     audio_channel_mask_t channelMask,
                                                     audio_format_t format,
                                                     audio_mixer_behavior_t behavior) {
    audio_mixer_attributes_t legacy;
    legacy.config.sample_rate = sampleRate;
    legacy.config.channel_mask = channelMask;
    legacy.config.format = format;
    legacy.mixer_behavior = behavior;
    return legacy;
}

media::AudioMixerAttributesInternal createAidlMixerAttributes(
        int32_t sampleRate, const media::audio::common::AudioChannelLayout& channelMask,
        const media::audio::common::AudioFormatDescription& format,
        media::AudioMixerBehavior behavior) {
    media::AudioMixerAttributesInternal aidl;
    aidl.config.sampleRate = sampleRate;
    aidl.config.channelMask = channelMask;
    aidl.config.format = format;
    aidl.mixerBehavior = behavior;
    return aidl;
}

AudioMix createLegacyAudioMix(const std::vector<AudioMixMatchCriterion>& criteria, uint32_t mixType,
                              audio_config_t format, uint32_t routeFlags,
                              audio_devices_t deviceType, const String8& registrationId,
                              uint32_t flags, sp<IBinder> token, uint32_t virtualDeviceId,
                              bool allowPrivilegedPlayback, bool voiceCommunicationAllowed,
                              bool isPersistent, bool isBatchCapture) {
    AudioMix legacy(criteria, mixType, format, routeFlags, registrationId, flags);
    legacy.mDeviceType = deviceType;
    legacy.mToken = token;
    legacy.mVirtualDeviceId = virtualDeviceId;
    legacy.mAllowPrivilegedMediaPlaybackCapture = allowPrivilegedPlayback;
    legacy.mVoiceCommunicationCaptureAllowed = voiceCommunicationAllowed;
    legacy.mIsPersistent = isPersistent;
    legacy.mIsBatchCapture = isBatchCapture;
    return legacy;
}

media::AudioMix createAidlAudioMix(const std::vector<media::AudioMixMatchCriterion>& criteria,
                                   media::AudioMixType mixType,
                                   const media::audio::common::AudioConfig& format,
                                   int32_t routeFlags,
                                   const media::audio::common::AudioDevice& device, int32_t cbFlags,
                                   sp<IBinder> token, int32_t virtualDeviceId,
                                   bool allowPrivilegedPlayback, bool voiceCommunicationAllowed,
                                   bool isPersistent, bool isBatchCapture) {
    media::AudioMix aidl;
    aidl.criteria = criteria;
    aidl.mixType = mixType;
    aidl.format = format;
    aidl.routeFlags = routeFlags;
    aidl.device = device;
    aidl.cbFlags = cbFlags;
    aidl.mToken = token;
    aidl.mVirtualDeviceId = virtualDeviceId;
    aidl.allowPrivilegedMediaPlaybackCapture = allowPrivilegedPlayback;
    aidl.voiceCommunicationCaptureAllowed = voiceCommunicationAllowed;
    aidl.mIsPersistent = isPersistent;
    aidl.isBatchCapture = isBatchCapture;
    return aidl;
}

}  // namespace

// AudioMixMatchCriterion Tests
using AudioMixMatchCriterionParam =
        std::pair<AudioMixMatchCriterion, media::AudioMixMatchCriterion>;
class AudioMixMatchCriterionTest : public ConversionTest<AudioMixMatchCriterionParam> {};

TEST_P(AudioMixMatchCriterionTest, Legacy2Aidl) {
    auto [legacy, aidl] = GetParam();
    auto result = legacy2aidl_AudioMixMatchCriterion(legacy);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), aidl);
}

TEST_P(AudioMixMatchCriterionTest, Aidl2Legacy) {
    auto [legacy, aidl] = GetParam();
    auto result = aidl2legacy_AudioMixMatchCriterion(aidl);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), legacy);
}

INSTANTIATE_TEST_SUITE_P(
        PolicyAidlConversion, AudioMixMatchCriterionTest,
        ::testing::Values(
                // Usage
                std::make_pair(createLegacyCriterion(RULE_MATCH_ATTRIBUTE_USAGE, AUDIO_USAGE_MEDIA),
                               createAidlCriterion<media::AudioMixMatchCriterionValue::usage>(
                                       false, media::audio::common::AudioUsage::MEDIA)),
                std::make_pair(createLegacyCriterion(RULE_EXCLUDE_ATTRIBUTE_USAGE,
                                                     AUDIO_USAGE_MEDIA),
                               createAidlCriterion<media::AudioMixMatchCriterionValue::usage>(
                                       true, media::audio::common::AudioUsage::MEDIA)),
                // Source
                std::make_pair(createLegacyCriterion(RULE_MATCH_ATTRIBUTE_CAPTURE_PRESET,
                                                     AUDIO_SOURCE_MIC),
                               createAidlCriterion<media::AudioMixMatchCriterionValue::source>(
                                       false, media::audio::common::AudioSource::MIC)),
                std::make_pair(createLegacyCriterion(RULE_EXCLUDE_ATTRIBUTE_CAPTURE_PRESET,
                                                     AUDIO_SOURCE_MIC),
                               createAidlCriterion<media::AudioMixMatchCriterionValue::source>(
                                       true, media::audio::common::AudioSource::MIC)),
                // UID
                std::make_pair(createLegacyCriterionUid(RULE_MATCH_UID, 1000),
                               createAidlCriterion<media::AudioMixMatchCriterionValue::uid>(false,
                                                                                            1000)),
                std::make_pair(createLegacyCriterionUid(RULE_EXCLUDE_UID, 1000),
                               createAidlCriterion<media::AudioMixMatchCriterionValue::uid>(true,
                                                                                            1000)),
                // UserId
                std::make_pair(
                        createLegacyCriterionUserId(RULE_MATCH_USERID, 10),
                        createAidlCriterion<media::AudioMixMatchCriterionValue::userId>(false, 10)),
                std::make_pair(createLegacyCriterionUserId(RULE_EXCLUDE_USERID, 10),
                               createAidlCriterion<media::AudioMixMatchCriterionValue::userId>(true,
                                                                                               10)),
                // AudioSessionId
                std::make_pair(
                        createLegacyCriterionSession(RULE_MATCH_AUDIO_SESSION_ID,
                                                     static_cast<audio_session_t>(42)),
                        createAidlCriterion<media::AudioMixMatchCriterionValue::audioSessionId>(
                                false, 42)),
                std::make_pair(
                        createLegacyCriterionSession(RULE_EXCLUDE_AUDIO_SESSION_ID,
                                                     static_cast<audio_session_t>(42)),
                        createAidlCriterion<media::AudioMixMatchCriterionValue::audioSessionId>(
                                true, 42))));

// AudioMixerAttributesInternal Tests
using AudioMixerAttributesParam =
        std::pair<audio_mixer_attributes_t, media::AudioMixerAttributesInternal>;
class AudioMixerAttributesTest : public ConversionTest<AudioMixerAttributesParam> {};

TEST_P(AudioMixerAttributesTest, Legacy2Aidl) {
    auto [legacy, aidl] = GetParam();
    auto result = legacy2aidl_audio_mixer_attributes_t_AudioMixerAttributesInternal(legacy);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), aidl);
}

TEST_P(AudioMixerAttributesTest, Aidl2Legacy) {
    auto [legacy, aidl] = GetParam();
    auto result = aidl2legacy_AudioMixerAttributesInternal_audio_mixer_attributes_t(aidl);
    ASSERT_TRUE(result.ok());
    EXPECT_EQ(result.value(), legacy);
}

INSTANTIATE_TEST_SUITE_P(
        PolicyAidlConversion, AudioMixerAttributesTest,
        ::testing::Values(
                std::make_pair(
                        createLegacyMixerAttributes(44100, AUDIO_CHANNEL_OUT_STEREO,
                                                    AUDIO_FORMAT_PCM_16_BIT,
                                                    AUDIO_MIXER_BEHAVIOR_DEFAULT),
                        createAidlMixerAttributes(
                                44100,
                                media::audio::common::AudioChannelLayout::make<
                                        media::audio::common::AudioChannelLayout::layoutMask>(
                                        media::audio::common::AudioChannelLayout::LAYOUT_STEREO),
                                makeAidlFormatDescription(
                                        media::audio::common::AudioFormatType::PCM,
                                        media::audio::common::PcmType::INT_16_BIT),
                                media::AudioMixerBehavior::DEFAULT)),
                std::make_pair(
                        createLegacyMixerAttributes(48000, AUDIO_CHANNEL_OUT_MONO,
                                                    AUDIO_FORMAT_PCM_8_BIT,
                                                    AUDIO_MIXER_BEHAVIOR_BIT_PERFECT),
                        createAidlMixerAttributes(
                                48000,
                                media::audio::common::AudioChannelLayout::make<
                                        media::audio::common::AudioChannelLayout::layoutMask>(
                                        media::audio::common::AudioChannelLayout::LAYOUT_MONO),
                                makeAidlFormatDescription(
                                        media::audio::common::AudioFormatType::PCM,
                                        media::audio::common::PcmType::UINT_8_BIT),
                                media::AudioMixerBehavior::BIT_PERFECT))));

// AudioMix Tests
TEST(AudioMixTest, RoundTrip) {
    std::vector<AudioMixMatchCriterion> legacyCriteria = {
            createLegacyCriterion(RULE_MATCH_ATTRIBUTE_USAGE, AUDIO_USAGE_MEDIA)};
    audio_config_t legacyFormat = AUDIO_CONFIG_INITIALIZER;
    legacyFormat.sample_rate = 48000;
    legacyFormat.channel_mask = AUDIO_CHANNEL_OUT_STEREO;
    legacyFormat.format = AUDIO_FORMAT_PCM_16_BIT;
    legacyFormat.offload_info.version = AUDIO_OFFLOAD_INFO_VERSION_CURRENT;
    legacyFormat.offload_info.size = sizeof(audio_offload_info_t);
    legacyFormat.offload_info.sample_rate = 44100;
    legacyFormat.offload_info.channel_mask = AUDIO_CHANNEL_OUT_STEREO;
    legacyFormat.offload_info.format = AUDIO_FORMAT_MP3;
    legacyFormat.offload_info.stream_type = AUDIO_STREAM_MUSIC;
    legacyFormat.offload_info.bit_rate = 192000;
    legacyFormat.offload_info.duration_us = 120000000;
    legacyFormat.offload_info.has_video = false;
    legacyFormat.offload_info.is_streaming = false;
    legacyFormat.offload_info.bit_width = 16;
    legacyFormat.offload_info.offload_buffer_size = 1024;
    legacyFormat.offload_info.usage = AUDIO_USAGE_MEDIA;
    legacyFormat.offload_info.encapsulation_mode = AUDIO_ENCAPSULATION_MODE_NONE;
    legacyFormat.offload_info.content_id = 42;
    legacyFormat.offload_info.sync_id = 100;

    sp<IBinder> token = sp<BBinder>::make();

    AudioMix legacyMix = createLegacyAudioMix(legacyCriteria, MIX_TYPE_PLAYERS, legacyFormat,
                                              MIX_ROUTE_FLAG_RENDER, AUDIO_DEVICE_OUT_SPEAKER,
                                              String8(""), AudioMix::kCbFlagNotifyActivity, token,
                                              42,    // virtualDeviceId
                                              true,  // allowPrivilegedPlayback
                                              true,  // voiceCommunicationAllowed
                                              true,  // isPersistent
                                              true   // isBatchCapture
    );

    std::vector<media::AudioMixMatchCriterion> aidlCriteria = {
            createAidlCriterion<media::AudioMixMatchCriterionValue::usage>(
                    false, media::audio::common::AudioUsage::MEDIA)};
    media::audio::common::AudioConfig aidlFormat;
    aidlFormat.base.sampleRate = 48000;
    aidlFormat.base.channelMask = media::audio::common::AudioChannelLayout::make<
            media::audio::common::AudioChannelLayout::layoutMask>(
            media::audio::common::AudioChannelLayout::LAYOUT_STEREO);
    aidlFormat.base.format = makeAidlFormatDescription(media::audio::common::AudioFormatType::PCM,
                                                       media::audio::common::PcmType::INT_16_BIT);

    media::audio::common::AudioOffloadInfo aidlOffloadInfo;
    aidlOffloadInfo.base.sampleRate = 44100;
    aidlOffloadInfo.base.channelMask = media::audio::common::AudioChannelLayout::make<
            media::audio::common::AudioChannelLayout::layoutMask>(
            media::audio::common::AudioChannelLayout::LAYOUT_STEREO);
    aidlOffloadInfo.base.format =
            makeAidlFormatDescription(media::audio::common::AudioFormatType::NON_PCM, "audio/mpeg");
    aidlOffloadInfo.streamType = media::audio::common::AudioStreamType::MUSIC;
    aidlOffloadInfo.bitRatePerSecond = 192000;
    aidlOffloadInfo.durationUs = 120000000;
    aidlOffloadInfo.hasVideo = false;
    aidlOffloadInfo.isStreaming = false;
    aidlOffloadInfo.bitWidth = 16;
    aidlOffloadInfo.offloadBufferSize = 1024;
    aidlOffloadInfo.usage = media::audio::common::AudioUsage::MEDIA;
    aidlOffloadInfo.encapsulationMode = media::audio::common::AudioEncapsulationMode::NONE;
    aidlOffloadInfo.contentId = 42;
    aidlOffloadInfo.syncId = 100;

    aidlFormat.offloadInfo = aidlOffloadInfo;
    aidlFormat.frameCount = 0;

    media::audio::common::AudioDevice aidlDevice;
    aidlDevice.type.type = media::audio::common::AudioDeviceType::OUT_SPEAKER;
    aidlDevice.address = media::audio::common::AudioDeviceAddress::make<
            media::audio::common::AudioDeviceAddress::id>("");

    media::AudioMix aidlMix = createAidlAudioMix(
            aidlCriteria, media::AudioMixType::PLAYERS, aidlFormat,
            1 << static_cast<int32_t>(media::AudioMixRouteFlag::RENDER), aidlDevice,
            1 << static_cast<int32_t>(media::AudioMixCallbackFlag::NOTIFY_ACTIVITY), token, 42,
            true, true, true, true);

    // Test Legacy -> AIDL
    {
        auto result = legacy2aidl_AudioMix(legacyMix);
        ASSERT_TRUE(result.ok());
        EXPECT_EQ(result.value(), aidlMix);
    }

    // Test AIDL -> Legacy
    {
        auto result = aidl2legacy_AudioMix(aidlMix);
        ASSERT_TRUE(result.ok());
        EXPECT_EQ(result.value(), legacyMix);
    }
}
