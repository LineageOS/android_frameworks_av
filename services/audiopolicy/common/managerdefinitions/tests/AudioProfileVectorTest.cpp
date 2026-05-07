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

#include <media/AudioProfile.h>
#include "AudioProfileVectorHelper.h"

using namespace android;

class AudioProfileVectorTest : public ::testing::Test {};

TEST_F(AudioProfileVectorTest, AddAndSize) {
    AudioProfileVector vector;
    EXPECT_TRUE(vector.empty());

    sp<AudioProfile> profile1 =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                             SampleRateSet{48000});
    ssize_t index = vector.add(profile1);
    EXPECT_EQ(0, index);
    EXPECT_EQ(1u, vector.size());
    EXPECT_EQ(profile1, vector.at(0));
}

TEST_F(AudioProfileVectorTest, ClearProfiles) {
    AudioProfileVector vector;

    // 1. Dynamic format, valid format -> should be removed
    sp<AudioProfile> dynamicFormatProfile =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                             SampleRateSet{48000});
    dynamicFormatProfile->setDynamicFormat(true);
    vector.add(dynamicFormatProfile);

    // 2. Non-dynamic format -> should NOT be removed, but cleared (dynamic channels/rates cleared)
    sp<AudioProfile> nonDynamicProfile =
            new AudioProfile(AUDIO_FORMAT_PCM_32_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                             SampleRateSet{48000});
    nonDynamicProfile->setDynamicChannels(true);
    nonDynamicProfile->setDynamicRate(true);
    vector.add(nonDynamicProfile);

    EXPECT_EQ(2u, vector.size());

    vector.clearProfiles();

    // Dynamic format profile should be removed
    EXPECT_EQ(1u, vector.size());
    EXPECT_EQ(nonDynamicProfile, vector.at(0));

    // Non-dynamic profile should be cleared (channels and rates empty because they were dynamic)
    EXPECT_TRUE(nonDynamicProfile->getChannels().empty());
    EXPECT_TRUE(nonDynamicProfile->getSampleRates().empty());
}

TEST_F(AudioProfileVectorTest, GetFirstValidProfile) {
    AudioProfileVector vector;
    EXPECT_EQ(nullptr, vector.getFirstValidProfile());
    EXPECT_FALSE(vector.hasValidProfile());

    // Invalid profile (no channels/rates)
    sp<AudioProfile> invalidProfile =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{}, SampleRateSet{});
    vector.add(invalidProfile);
    EXPECT_EQ(nullptr, vector.getFirstValidProfile());
    EXPECT_FALSE(vector.hasValidProfile());

    // Valid profile
    sp<AudioProfile> validProfile =
            new AudioProfile(AUDIO_FORMAT_PCM_32_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                             SampleRateSet{48000});
    vector.add(validProfile);
    EXPECT_EQ(validProfile, vector.getFirstValidProfile());
    EXPECT_TRUE(vector.hasValidProfile());

    // getFirstValidProfileFor
    EXPECT_EQ(nullptr, vector.getFirstValidProfileFor(AUDIO_FORMAT_PCM_16_BIT));
    EXPECT_EQ(validProfile, vector.getFirstValidProfileFor(AUDIO_FORMAT_PCM_32_BIT));
}

TEST_F(AudioProfileVectorTest, GetSupportedFormats) {
    AudioProfileVector vector;
    EXPECT_TRUE(vector.getSupportedFormats().empty());

    sp<AudioProfile> defaultFormatProfile = new AudioProfile(
            AUDIO_FORMAT_DEFAULT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO}, SampleRateSet{48000});
    vector.add(defaultFormatProfile);
    EXPECT_TRUE(vector.getSupportedFormats().empty());

    sp<AudioProfile> pcm16Profile =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                             SampleRateSet{48000});
    vector.add(pcm16Profile);

    FormatVector expected = {AUDIO_FORMAT_PCM_16_BIT};
    EXPECT_EQ(expected, vector.getSupportedFormats());
}

TEST_F(AudioProfileVectorTest, DynamicProperties) {
    AudioProfileVector vector;
    EXPECT_FALSE(vector.hasDynamicFormat());
    EXPECT_FALSE(vector.hasDynamicProfile());

    sp<AudioProfile> profile =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                             SampleRateSet{48000});
    vector.add(profile);
    EXPECT_FALSE(vector.hasDynamicFormat());
    EXPECT_FALSE(vector.hasDynamicProfile());
    EXPECT_FALSE(vector.hasDynamicChannelsFor(AUDIO_FORMAT_PCM_16_BIT));
    EXPECT_FALSE(vector.hasDynamicRateFor(AUDIO_FORMAT_PCM_16_BIT));

    profile->setDynamicFormat(true);
    EXPECT_TRUE(vector.hasDynamicFormat());
    EXPECT_TRUE(vector.hasDynamicProfile());

    profile->setDynamicFormat(false);
    profile->setDynamicChannels(true);
    EXPECT_TRUE(vector.hasDynamicProfile());
    EXPECT_TRUE(vector.hasDynamicChannelsFor(AUDIO_FORMAT_PCM_16_BIT));
    EXPECT_FALSE(vector.hasDynamicChannelsFor(AUDIO_FORMAT_PCM_32_BIT));

    profile->setDynamicChannels(false);
    profile->setDynamicRate(true);
    EXPECT_TRUE(vector.hasDynamicProfile());
    EXPECT_TRUE(vector.hasDynamicRateFor(AUDIO_FORMAT_PCM_16_BIT));
    EXPECT_FALSE(vector.hasDynamicRateFor(AUDIO_FORMAT_PCM_32_BIT));
}

TEST_F(AudioProfileVectorTest, GetSampleRatesAndChannelMasks) {
    AudioProfileVector vector;
    EXPECT_TRUE(vector.getSampleRatesFor(AUDIO_FORMAT_PCM_16_BIT).empty());
    EXPECT_TRUE(vector.getChannelMasksFor(AUDIO_FORMAT_PCM_16_BIT).empty());

    SampleRateSet rates = {44100, 48000};
    ChannelMaskSet channels = {AUDIO_CHANNEL_OUT_MONO, AUDIO_CHANNEL_OUT_STEREO};
    sp<AudioProfile> profile = new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, channels, rates);
    vector.add(profile);

    EXPECT_EQ(rates, vector.getSampleRatesFor(AUDIO_FORMAT_PCM_16_BIT));
    EXPECT_EQ(channels, vector.getChannelMasksFor(AUDIO_FORMAT_PCM_16_BIT));

    EXPECT_TRUE(vector.getSampleRatesFor(AUDIO_FORMAT_PCM_32_BIT).empty());
    EXPECT_TRUE(vector.getChannelMasksFor(AUDIO_FORMAT_PCM_32_BIT).empty());
}

TEST_F(AudioProfileVectorTest, Contains) {
    AudioProfileVector vector;
    sp<AudioProfile> profile1 =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                             SampleRateSet{48000});
    EXPECT_FALSE(vector.contains(profile1));

    vector.add(profile1);
    EXPECT_TRUE(vector.contains(profile1));

    sp<AudioProfile> profile2 =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                             SampleRateSet{48000});
    EXPECT_TRUE(vector.contains(profile2));

    profile2->setDynamicFormat(true);
    EXPECT_FALSE(vector.contains(profile2));
    EXPECT_TRUE(vector.contains(profile2, true /*ignoreDynamicFlags*/));
}

TEST_F(AudioProfileVectorTest, Equals) {
    AudioProfileVector vector1;
    AudioProfileVector vector2;
    EXPECT_TRUE(vector1.equals(vector2));

    sp<AudioProfile> profile1 =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                             SampleRateSet{48000});
    vector1.add(profile1);
    EXPECT_FALSE(vector1.equals(vector2));

    vector2.add(profile1);
    EXPECT_TRUE(vector1.equals(vector2));

    sp<AudioProfile> profile2 =
            new AudioProfile(AUDIO_FORMAT_PCM_32_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                             SampleRateSet{48000});
    vector2.clear();
    vector2.add(profile2);
    EXPECT_FALSE(vector1.equals(vector2));
}

TEST_F(AudioProfileVectorTest, AddAllValidProfiles) {
    AudioProfileVector vector1;
    AudioProfileVector vector2;

    sp<AudioProfile> invalidProfile =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{}, SampleRateSet{});
    sp<AudioProfile> validProfile1 =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                             SampleRateSet{48000});
    sp<AudioProfile> validProfile2 =
            new AudioProfile(AUDIO_FORMAT_PCM_32_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                             SampleRateSet{48000});
    vector2.add(invalidProfile);
    vector2.add(validProfile1);
    vector2.add(validProfile2);
    vector1.add(validProfile1);
    vector1.addAllValidProfiles(vector2);

    EXPECT_EQ(2u, vector1.size());
    EXPECT_TRUE(vector1.contains(validProfile1));
    EXPECT_TRUE(vector1.contains(validProfile2));
}

TEST_F(AudioProfileVectorTest, GetSupportedChannelMasks) {
    AudioProfileVector vector;
    EXPECT_TRUE(vector.getSupportedChannelMasks().empty());

    sp<AudioProfile> profile1 = new AudioProfile(
            AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_MONO}, SampleRateSet{48000});
    sp<AudioProfile> profile2 =
            new AudioProfile(AUDIO_FORMAT_PCM_32_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                             SampleRateSet{48000});
    sp<AudioProfile> invalidProfile =
            new AudioProfile(AUDIO_FORMAT_PCM_8_BIT, ChannelMaskSet{}, SampleRateSet{});
    vector.add(profile1);
    vector.add(profile2);
    vector.add(invalidProfile);

    ChannelMaskSet expected = {AUDIO_CHANNEL_OUT_MONO, AUDIO_CHANNEL_OUT_STEREO};
    EXPECT_EQ(expected, vector.getSupportedChannelMasks());
}

TEST_F(AudioProfileVectorTest, SortAudioProfiles) {
    AudioProfileVector vector;
    sp<AudioProfile> pcm16 =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{}, SampleRateSet{});
    sp<AudioProfile> pcmFloat =
            new AudioProfile(AUDIO_FORMAT_PCM_FLOAT, ChannelMaskSet{}, SampleRateSet{});
    sp<AudioProfile> mp3 = new AudioProfile(AUDIO_FORMAT_MP3, ChannelMaskSet{}, SampleRateSet{});
    sp<AudioProfile> def =
            new AudioProfile(AUDIO_FORMAT_DEFAULT, ChannelMaskSet{}, SampleRateSet{});

    vector.add(pcmFloat);
    vector.add(mp3);
    vector.add(def);
    vector.add(pcm16);

    sortAudioProfiles(vector);

    ASSERT_EQ(4u, vector.size());
    EXPECT_EQ(def, vector.at(0));
    EXPECT_EQ(pcm16, vector.at(1));
    EXPECT_EQ(pcmFloat, vector.at(2));
    EXPECT_EQ(mp3, vector.at(3));
}

TEST_F(AudioProfileVectorTest, AddAudioProfileAndSort) {
    AudioProfileVector vector;
    sp<AudioProfile> pcm16 =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{}, SampleRateSet{});
    sp<AudioProfile> pcmFloat =
            new AudioProfile(AUDIO_FORMAT_PCM_FLOAT, ChannelMaskSet{}, SampleRateSet{});

    addAudioProfileAndSort(vector, pcmFloat);
    EXPECT_EQ(1u, vector.size());
    EXPECT_EQ(pcmFloat, vector.at(0));

    addAudioProfileAndSort(vector, pcm16);
    EXPECT_EQ(2u, vector.size());
    EXPECT_EQ(pcm16, vector.at(0));
    EXPECT_EQ(pcmFloat, vector.at(1));
}

TEST_F(AudioProfileVectorTest, AddProfilesForFormats) {
    AudioProfileVector vector;

    FormatVector formats = {AUDIO_FORMAT_PCM_16_BIT, AUDIO_FORMAT_PCM_32_BIT};
    addProfilesForFormats(vector, formats);
    EXPECT_TRUE(vector.empty());

    SampleRateSet rates = {48000};
    ChannelMaskSet channels = {AUDIO_CHANNEL_OUT_STEREO};
    sp<AudioProfile> templateProfile = new AudioProfile(AUDIO_FORMAT_DEFAULT, channels, rates);
    templateProfile->setDynamicChannels(true);
    templateProfile->setDynamicRate(true);
    vector.add(templateProfile);

    addProfilesForFormats(vector, formats);

    ASSERT_EQ(3u, vector.size());
    EXPECT_EQ(templateProfile, vector.at(0));

    sp<AudioProfile> pcm16 = vector.at(1);
    EXPECT_EQ(AUDIO_FORMAT_PCM_16_BIT, pcm16->getFormat());
    EXPECT_EQ(channels, pcm16->getChannels());
    EXPECT_EQ(rates, pcm16->getSampleRates());
    EXPECT_TRUE(pcm16->isDynamicFormat());
    EXPECT_TRUE(pcm16->isDynamicChannels());
    EXPECT_TRUE(pcm16->isDynamicRate());

    sp<AudioProfile> pcm32 = vector.at(2);
    EXPECT_EQ(AUDIO_FORMAT_PCM_32_BIT, pcm32->getFormat());
    EXPECT_TRUE(pcm32->isDynamicFormat());

    addProfilesForFormats(vector, formats);
    EXPECT_EQ(3u, vector.size());
}

TEST_F(AudioProfileVectorTest, AddDynamicAudioProfileAndSort) {
    AudioProfileVector vector;

    // Case 0: Invalid format (DEFAULT) -> ignored
    sp<AudioProfile> invalidFormat = new AudioProfile(
            AUDIO_FORMAT_DEFAULT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO}, SampleRateSet{48000});
    addDynamicAudioProfileAndSort(vector, invalidFormat);
    EXPECT_TRUE(vector.empty());

    // Case 1: Invalid channels AND invalid rates
    sp<AudioProfile> templateProfile = new AudioProfile(
            AUDIO_FORMAT_DEFAULT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO}, SampleRateSet{48000});
    vector.add(templateProfile);

    sp<AudioProfile> invalidChannelsRates =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{}, SampleRateSet{});
    addDynamicAudioProfileAndSort(vector, invalidChannelsRates);
    ASSERT_EQ(2u, vector.size());
    EXPECT_EQ(AUDIO_FORMAT_PCM_16_BIT, vector.at(1)->getFormat());
    EXPECT_EQ(templateProfile->getChannels(), vector.at(1)->getChannels());
    EXPECT_EQ(templateProfile->getSampleRates(), vector.at(1)->getSampleRates());

    vector.clear();

    // Case 2: Invalid channels AND valid rates
    sp<AudioProfile> dynamicRateProfile = new AudioProfile(
            AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO}, SampleRateSet{});
    dynamicRateProfile->setDynamicRate(true);
    vector.add(dynamicRateProfile);

    SampleRateSet newRates = {44100, 48000};
    sp<AudioProfile> profileWithRates =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{}, newRates);
    addDynamicAudioProfileAndSort(vector, profileWithRates);
    ASSERT_EQ(1u, vector.size());
    EXPECT_EQ(newRates, vector.at(0)->getSampleRates());

    SampleRateSet newRates2 = {96000};
    sp<AudioProfile> profileWithRates2 =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{}, newRates2);
    addDynamicAudioProfileAndSort(vector, profileWithRates2);
    ASSERT_EQ(2u, vector.size());
    EXPECT_TRUE(vector.at(0)->getSampleRates() == newRates ||
                vector.at(0)->getSampleRates() == newRates2);

    vector.clear();

    // Case 3: Valid channels AND invalid rates
    sp<AudioProfile> dynamicChannelsProfile =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{}, SampleRateSet{48000});
    dynamicChannelsProfile->setDynamicChannels(true);
    vector.add(dynamicChannelsProfile);

    ChannelMaskSet newChannels = {AUDIO_CHANNEL_OUT_STEREO};
    sp<AudioProfile> profileWithChannels =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, newChannels, SampleRateSet{});
    addDynamicAudioProfileAndSort(vector, profileWithChannels);
    ASSERT_EQ(1u, vector.size());
    EXPECT_EQ(newChannels, vector.at(0)->getChannels());

    // Case 4: Valid channels AND valid rates
    sp<AudioProfile> fullProfile =
            new AudioProfile(AUDIO_FORMAT_PCM_32_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                             SampleRateSet{96000});
    addDynamicAudioProfileAndSort(vector, fullProfile);
    ASSERT_EQ(2u, vector.size());
    EXPECT_EQ(AUDIO_FORMAT_PCM_16_BIT, vector.at(0)->getFormat());
    EXPECT_EQ(AUDIO_FORMAT_PCM_32_BIT, vector.at(1)->getFormat());
    EXPECT_TRUE(vector.at(1)->isDynamicFormat());

    addDynamicAudioProfileAndSort(vector, fullProfile);
    EXPECT_EQ(2u, vector.size());
}

TEST_F(AudioProfileVectorTest, AppendAudioProfiles) {
    AudioProfileVector vector1;
    AudioProfileVector vector2;

    sp<AudioProfile> p1 =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{}, SampleRateSet{});
    sp<AudioProfile> p2 =
            new AudioProfile(AUDIO_FORMAT_PCM_32_BIT, ChannelMaskSet{}, SampleRateSet{});

    vector1.add(p1);
    vector2.add(p2);

    appendAudioProfiles(vector1, vector2);

    ASSERT_EQ(2u, vector1.size());
    EXPECT_EQ(p1, vector1.at(0));
    EXPECT_EQ(p2, vector1.at(1));
}

TEST_F(AudioProfileVectorTest, CheckExactAndIdenticalProfile) {
    AudioProfileVector vector;

    EXPECT_EQ(NO_ERROR,
              checkExactProfile(vector, 48000, AUDIO_CHANNEL_OUT_STEREO, AUDIO_FORMAT_PCM_16_BIT));
    EXPECT_EQ(NO_ERROR, checkIdenticalProfile(vector, 48000, AUDIO_CHANNEL_OUT_STEREO,
                                              AUDIO_FORMAT_PCM_16_BIT));

    sp<AudioProfile> profile =
            new AudioProfile(AUDIO_FORMAT_PCM_32_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                             SampleRateSet{48000});
    vector.add(profile);

    EXPECT_EQ(NO_ERROR,
              checkExactProfile(vector, 48000, AUDIO_CHANNEL_OUT_STEREO, AUDIO_FORMAT_PCM_32_BIT));
    EXPECT_EQ(NO_ERROR, checkIdenticalProfile(vector, 48000, AUDIO_CHANNEL_OUT_STEREO,
                                              AUDIO_FORMAT_PCM_32_BIT));

    EXPECT_EQ(NO_ERROR,
              checkExactProfile(vector, 48000, AUDIO_CHANNEL_OUT_STEREO, AUDIO_FORMAT_PCM_FLOAT));
    EXPECT_EQ(BAD_VALUE, checkIdenticalProfile(vector, 48000, AUDIO_CHANNEL_OUT_STEREO,
                                               AUDIO_FORMAT_PCM_FLOAT));

    EXPECT_EQ(BAD_VALUE,
              checkExactProfile(vector, 48000, AUDIO_CHANNEL_OUT_STEREO, AUDIO_FORMAT_PCM_16_BIT));
    EXPECT_EQ(BAD_VALUE, checkIdenticalProfile(vector, 48000, AUDIO_CHANNEL_OUT_STEREO,
                                               AUDIO_FORMAT_PCM_16_BIT));

    EXPECT_EQ(BAD_VALUE,
              checkExactProfile(vector, 44100, AUDIO_CHANNEL_OUT_STEREO, AUDIO_FORMAT_PCM_32_BIT));
    EXPECT_EQ(BAD_VALUE,
              checkExactProfile(vector, 48000, AUDIO_CHANNEL_OUT_MONO, AUDIO_FORMAT_PCM_32_BIT));
}

TEST_F(AudioProfileVectorTest, CheckCompatibleProfile) {
    AudioProfileVector vector;

    uint32_t rate = 48000;
    audio_channel_mask_t channels = AUDIO_CHANNEL_OUT_STEREO;
    audio_format_t format = AUDIO_FORMAT_PCM_16_BIT;
    EXPECT_EQ(NO_ERROR, checkCompatibleProfile(vector, rate, channels, format, AUDIO_PORT_TYPE_MIX,
                                               AUDIO_PORT_ROLE_SOURCE));

    sp<AudioProfile> profile =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                             SampleRateSet{48000});
    vector.add(profile);

    // 1. Exact match
    rate = 48000;
    channels = AUDIO_CHANNEL_OUT_STEREO;
    format = AUDIO_FORMAT_PCM_16_BIT;
    EXPECT_EQ(NO_ERROR, checkCompatibleProfile(vector, rate, channels, format, AUDIO_PORT_TYPE_MIX,
                                               AUDIO_PORT_ROLE_SOURCE));
    EXPECT_EQ(48000u, rate);
    EXPECT_EQ(AUDIO_CHANNEL_OUT_STEREO, channels);
    EXPECT_EQ(AUDIO_FORMAT_PCM_16_BIT, format);

    // 2. Compatible rate
    rate = 44100;
    channels = AUDIO_CHANNEL_OUT_STEREO;
    format = AUDIO_FORMAT_PCM_16_BIT;
    EXPECT_EQ(NO_ERROR, checkCompatibleProfile(vector, rate, channels, format, AUDIO_PORT_TYPE_MIX,
                                               AUDIO_PORT_ROLE_SOURCE));
    EXPECT_EQ(48000u, rate);

    // 3. Compatible channel mask (Record case)
    vector.clear();
    sp<AudioProfile> inputProfile = new AudioProfile(
            AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_IN_STEREO}, SampleRateSet{48000});
    vector.add(inputProfile);

    rate = 48000;
    channels = AUDIO_CHANNEL_IN_MONO;
    format = AUDIO_FORMAT_PCM_16_BIT;
    EXPECT_EQ(NO_ERROR, checkCompatibleProfile(vector, rate, channels, format, AUDIO_PORT_TYPE_MIX,
                                               AUDIO_PORT_ROLE_SINK));
    EXPECT_EQ(AUDIO_CHANNEL_IN_STEREO, channels);

    // 4. Inexact format match (Record case, linear PCM)
    rate = 48000;
    channels = AUDIO_CHANNEL_IN_STEREO;
    format = AUDIO_FORMAT_PCM_24_BIT_PACKED;
    EXPECT_EQ(NO_ERROR, checkCompatibleProfile(vector, rate, channels, format, AUDIO_PORT_TYPE_MIX,
                                               AUDIO_PORT_ROLE_SINK));
    EXPECT_EQ(AUDIO_FORMAT_PCM_16_BIT, format);
}

TEST_F(AudioProfileVectorTest, FindBestMatchingOutputConfig) {
    AudioProfileVector inputProfiles;
    AudioProfileVector outputProfiles;

    inputProfiles.add(new AudioProfile(AUDIO_FORMAT_PCM_16_BIT,
                                       ChannelMaskSet{AUDIO_CHANNEL_IN_STEREO},
                                       SampleRateSet{44100, 48000}));
    inputProfiles.add(new AudioProfile(AUDIO_FORMAT_PCM_24_BIT_PACKED,
                                       ChannelMaskSet{AUDIO_CHANNEL_IN_STEREO},
                                       SampleRateSet{48000}));

    outputProfiles.add(
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT,
                             ChannelMaskSet{AUDIO_CHANNEL_OUT_MONO, AUDIO_CHANNEL_OUT_STEREO},
                             SampleRateSet{48000, 96000}));
    outputProfiles.add(new AudioProfile(AUDIO_FORMAT_PCM_32_BIT,
                                        ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                                        SampleRateSet{48000}));

    std::vector<audio_format_t> preferredFormats = {AUDIO_FORMAT_PCM_24_BIT_PACKED,
                                                    AUDIO_FORMAT_PCM_16_BIT};
    std::vector<audio_channel_mask_t> preferredChannels = {AUDIO_CHANNEL_OUT_STEREO,
                                                           AUDIO_CHANNEL_OUT_MONO};

    audio_config_base bestConfig;
    memset(&bestConfig, 0, sizeof(audio_config_base));

    // 1. Test with preferHigherSamplingRates = true
    EXPECT_EQ(NO_ERROR, findBestMatchingOutputConfig(
                                inputProfiles, outputProfiles, preferredFormats, preferredChannels,
                                true /*preferHigherSamplingRates*/, bestConfig));
    EXPECT_EQ(AUDIO_FORMAT_PCM_16_BIT, bestConfig.format);
    EXPECT_EQ(AUDIO_CHANNEL_OUT_STEREO, bestConfig.channel_mask);
    EXPECT_EQ(48000u, bestConfig.sample_rate);

    // 2. Test where rate preference matters
    outputProfiles.clear();
    outputProfiles.add(new AudioProfile(AUDIO_FORMAT_PCM_16_BIT,
                                        ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                                        SampleRateSet{44100, 48000}));

    EXPECT_EQ(NO_ERROR, findBestMatchingOutputConfig(
                                inputProfiles, outputProfiles, preferredFormats, preferredChannels,
                                true /*preferHigherSamplingRates*/, bestConfig));
    EXPECT_EQ(48000u, bestConfig.sample_rate);

    EXPECT_EQ(NO_ERROR, findBestMatchingOutputConfig(
                                inputProfiles, outputProfiles, preferredFormats, preferredChannels,
                                false /*preferHigherSamplingRates*/, bestConfig));
    EXPECT_EQ(44100u, bestConfig.sample_rate);
}

TEST_F(AudioProfileVectorTest, IntersectAudioProfiles) {
    // 1. Empty inputs
    {
        AudioProfileVector v1;
        AudioProfileVector v2;
        AudioProfileVector result = intersectAudioProfiles(v1, v2);
        EXPECT_TRUE(result.empty());
    }

    // 2. One empty input
    {
        AudioProfileVector v1;
        AudioProfileVector v2;
        v2.add(new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                                SampleRateSet{48000}));
        AudioProfileVector result = intersectAudioProfiles(v1, v2);
        EXPECT_TRUE(result.empty());

        result = intersectAudioProfiles(v2, v1);
        EXPECT_TRUE(result.empty());
    }

    // 3. No intersection (disjoint formats)
    {
        AudioProfileVector v1;
        v1.add(new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                                SampleRateSet{48000}));
        AudioProfileVector v2;
        v2.add(new AudioProfile(AUDIO_FORMAT_PCM_32_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                                SampleRateSet{48000}));
        AudioProfileVector result = intersectAudioProfiles(v1, v2);
        EXPECT_TRUE(result.empty());
    }

    // 4. No intersection (disjoint channels)
    {
        AudioProfileVector v1;
        v1.add(new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                                SampleRateSet{48000}));
        AudioProfileVector v2;
        v2.add(new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_MONO},
                                SampleRateSet{48000}));
        AudioProfileVector result = intersectAudioProfiles(v1, v2);
        EXPECT_TRUE(result.empty());
    }

    // 5. No intersection (disjoint rates)
    {
        AudioProfileVector v1;
        v1.add(new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                                SampleRateSet{48000}));
        AudioProfileVector v2;
        v2.add(new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                                SampleRateSet{44100}));
        AudioProfileVector result = intersectAudioProfiles(v1, v2);
        EXPECT_TRUE(result.empty());
    }

    // 6. Exact match
    {
        AudioProfileVector v1;
        v1.add(new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                                SampleRateSet{48000}));
        AudioProfileVector v2;
        v2.add(new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                                SampleRateSet{48000}));
        AudioProfileVector result = intersectAudioProfiles(v1, v2);
        ASSERT_EQ(1u, result.size());
        EXPECT_EQ(AUDIO_FORMAT_PCM_16_BIT, result[0]->getFormat());
        EXPECT_EQ((ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO}), result[0]->getChannels());
        EXPECT_EQ((SampleRateSet{48000}), result[0]->getSampleRates());
    }

    // 7. Partial match (channels and rates intersection)
    {
        AudioProfileVector v1;
        v1.add(new AudioProfile(AUDIO_FORMAT_PCM_16_BIT,
                                ChannelMaskSet{AUDIO_CHANNEL_OUT_MONO, AUDIO_CHANNEL_OUT_STEREO},
                                SampleRateSet{44100, 48000}));
        AudioProfileVector v2;
        v2.add(new AudioProfile(AUDIO_FORMAT_PCM_16_BIT,
                                ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO, AUDIO_CHANNEL_OUT_5POINT1},
                                SampleRateSet{48000, 96000}));
        AudioProfileVector result = intersectAudioProfiles(v1, v2);
        ASSERT_EQ(1u, result.size());
        EXPECT_EQ(AUDIO_FORMAT_PCM_16_BIT, result[0]->getFormat());
        EXPECT_EQ((ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO}), result[0]->getChannels());
        EXPECT_EQ((SampleRateSet{48000}), result[0]->getSampleRates());
    }

    // 8. Multiple formats
    {
        AudioProfileVector v1;
        v1.add(new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                                SampleRateSet{48000}));
        v1.add(new AudioProfile(AUDIO_FORMAT_PCM_24_BIT_PACKED,
                                ChannelMaskSet{AUDIO_CHANNEL_OUT_MONO}, SampleRateSet{44100}));

        AudioProfileVector v2;
        v2.add(new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                                SampleRateSet{48000}));
        v2.add(new AudioProfile(AUDIO_FORMAT_PCM_32_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                                SampleRateSet{48000}));

        AudioProfileVector result = intersectAudioProfiles(v1, v2);
        ASSERT_EQ(1u, result.size());
        EXPECT_EQ(AUDIO_FORMAT_PCM_16_BIT, result[0]->getFormat());
        EXPECT_EQ((ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO}), result[0]->getChannels());
        EXPECT_EQ((SampleRateSet{48000}), result[0]->getSampleRates());
    }
}
