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

#include "DeviceDescriptor.h"
#include "HwModule.h"
#include "IOProfile.h"

using namespace android;

TEST(DeviceDescriptorTest, ConstructorAndInitialState) {
    // 1. Test explicit DeviceDescriptor(audio_devices_t type)
    {
        audio_devices_t type = AUDIO_DEVICE_OUT_SPEAKER;
        sp<DeviceDescriptor> device = new DeviceDescriptor(type);

        EXPECT_EQ(type, device->type());
        EXPECT_EQ("", device->getTagName());
        EXPECT_EQ("", device->address());
        EXPECT_TRUE(device->encodedFormats().empty());
        EXPECT_FALSE(device->isDynamic());
        EXPECT_EQ(AUDIO_FORMAT_DEFAULT, device->getEncodedFormat());
    }

    // 2. Test DeviceDescriptor(audio_devices_t type, const std::string &tagName,
    //    const FormatVector &encodedFormats)
    {
        audio_devices_t type = AUDIO_DEVICE_OUT_BLUETOOTH_A2DP;
        std::string tagName = "BT A2DP Out";
        FormatVector encodedFormats = {AUDIO_FORMAT_SBC, AUDIO_FORMAT_APTX};
        sp<DeviceDescriptor> device = new DeviceDescriptor(type, tagName, encodedFormats);

        EXPECT_EQ(type, device->type());
        EXPECT_EQ(tagName, device->getTagName());
        EXPECT_EQ("", device->address());
        EXPECT_EQ(encodedFormats, device->encodedFormats());
        EXPECT_FALSE(device->isDynamic());
    }

    // 3. Test DeviceDescriptor(audio_devices_t type, const std::string &tagName,
    //    const std::string &address, const FormatVector &encodedFormats)
    {
        audio_devices_t type = AUDIO_DEVICE_OUT_REMOTE_SUBMIX;
        std::string tagName = "Submix Out";
        std::string address = "0";
        FormatVector encodedFormats = {AUDIO_FORMAT_PCM_16_BIT};
        sp<DeviceDescriptor> device = new DeviceDescriptor(type, tagName, address, encodedFormats);

        EXPECT_EQ(type, device->type());
        EXPECT_EQ(tagName, device->getTagName());
        EXPECT_EQ(address, device->address());
        EXPECT_EQ(encodedFormats, device->encodedFormats());
        EXPECT_FALSE(device->isDynamic());
    }

    // 4. Test DeviceDescriptor(const AudioDeviceTypeAddr &deviceTypeAddr,
    //    const std::string &tagName, const FormatVector &encodedFormats)
    {
        audio_devices_t type = AUDIO_DEVICE_IN_BUILTIN_MIC;
        std::string address = "bottom";
        AudioDeviceTypeAddr devTypeAddr(type, address);
        std::string tagName = "Builtin Mic";
        FormatVector encodedFormats = {AUDIO_FORMAT_PCM_FLOAT};
        sp<DeviceDescriptor> device = new DeviceDescriptor(devTypeAddr, tagName, encodedFormats);

        EXPECT_EQ(type, device->type());
        EXPECT_EQ(tagName, device->getTagName());
        EXPECT_EQ(address, device->address());
        EXPECT_EQ(encodedFormats, device->encodedFormats());
        EXPECT_FALSE(device->isDynamic());
        EXPECT_EQ(devTypeAddr, device->getDeviceTypeAddr());
    }
}

TEST(DeviceDescriptorTest, EncodedFormat) {
    // Scenario 1: Device without encoding capability (SPEAKER)
    {
        sp<DeviceDescriptor> device = new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER);
        EXPECT_TRUE(device->hasCurrentEncodedFormat());
        EXPECT_EQ(AUDIO_FORMAT_DEFAULT, device->getEncodedFormat());

        device->setEncodedFormat(AUDIO_FORMAT_AC3);
        EXPECT_EQ(AUDIO_FORMAT_AC3, device->getEncodedFormat());
        EXPECT_TRUE(device->hasCurrentEncodedFormat());  // Still true because no capability
    }

    // Scenario 2: Device with encoding capability (BLUETOOTH_A2DP) but empty mEncodedFormats
    {
        sp<DeviceDescriptor> device = new DeviceDescriptor(AUDIO_DEVICE_OUT_BLUETOOTH_A2DP);
        EXPECT_TRUE(device->hasCurrentEncodedFormat());  // True because mEncodedFormats is empty
    }

    // Scenario 3: Device with encoding capability (BLUETOOTH_A2DP) and non-empty mEncodedFormats
    {
        FormatVector encodedFormats = {AUDIO_FORMAT_SBC, AUDIO_FORMAT_APTX};
        sp<DeviceDescriptor> device = new DeviceDescriptor(AUDIO_DEVICE_OUT_BLUETOOTH_A2DP,
                                                           "BT A2DP Out", encodedFormats);

        // Initially mCurrentEncodedFormat is AUDIO_FORMAT_DEFAULT
        EXPECT_FALSE(device->hasCurrentEncodedFormat());
        EXPECT_EQ(AUDIO_FORMAT_DEFAULT, device->getEncodedFormat());

        // Set to a supported encoded format
        device->setEncodedFormat(AUDIO_FORMAT_SBC);
        EXPECT_EQ(AUDIO_FORMAT_SBC, device->getEncodedFormat());
        EXPECT_TRUE(device->hasCurrentEncodedFormat());

        // Set back to DEFAULT
        device->setEncodedFormat(AUDIO_FORMAT_DEFAULT);
        EXPECT_FALSE(device->hasCurrentEncodedFormat());
    }
}

TEST(DeviceDescriptorTest, DynamicStatus) {
    sp<DeviceDescriptor> device = new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER);
    EXPECT_FALSE(device->isDynamic());
    device->setDynamic();
    EXPECT_TRUE(device->isDynamic());
}

TEST(DeviceDescriptorTest, Equals) {
    {
        sp<DeviceDescriptor> devNull = nullptr;
        sp<DeviceDescriptor> speaker1 = new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER);
        sp<DeviceDescriptor> speaker2 = new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER);
        sp<DeviceDescriptor> earpiece = new DeviceDescriptor(AUDIO_DEVICE_OUT_EARPIECE);
        // 1. Null comparison
        EXPECT_FALSE(speaker1->equals(devNull));
        // 2. Same instance
        EXPECT_TRUE(speaker1->equals(speaker1));
        // 3. Same type, empty address
        EXPECT_TRUE(speaker1->equals(speaker2));
        // 4. Different type
        EXPECT_FALSE(speaker1->equals(earpiece));
    }

    // 5. Different address
    {
        sp<DeviceDescriptor> submix1 =
                new DeviceDescriptor(AUDIO_DEVICE_OUT_REMOTE_SUBMIX, "Submix", "0");
        sp<DeviceDescriptor> submix2 =
                new DeviceDescriptor(AUDIO_DEVICE_OUT_REMOTE_SUBMIX, "Submix", "1");
        EXPECT_FALSE(submix1->equals(submix2));
    }

    // 6. Same type/address, different encoded formats
    {
        FormatVector formats1 = {AUDIO_FORMAT_SBC};
        FormatVector formats2 = {AUDIO_FORMAT_APTX};
        sp<DeviceDescriptor> a2dp1 =
                new DeviceDescriptor(AUDIO_DEVICE_OUT_BLUETOOTH_A2DP, "A2DP", formats1);
        sp<DeviceDescriptor> a2dp2 =
                new DeviceDescriptor(AUDIO_DEVICE_OUT_BLUETOOTH_A2DP, "A2DP", formats2);
        EXPECT_FALSE(a2dp1->equals(a2dp2));
    }

    // 7. Same type/address, same encoded formats (same order)
    {
        FormatVector formats1 = {AUDIO_FORMAT_SBC, AUDIO_FORMAT_APTX};
        FormatVector formats2 = {AUDIO_FORMAT_SBC, AUDIO_FORMAT_APTX};
        sp<DeviceDescriptor> a2dp1 =
                new DeviceDescriptor(AUDIO_DEVICE_OUT_BLUETOOTH_A2DP, "A2DP", formats1);
        sp<DeviceDescriptor> a2dp2 =
                new DeviceDescriptor(AUDIO_DEVICE_OUT_BLUETOOTH_A2DP, "A2DP", formats2);
        EXPECT_TRUE(a2dp1->equals(a2dp2));
    }

    // 8. Same type/address, same encoded formats (different order)
    {
        FormatVector formats1 = {AUDIO_FORMAT_SBC, AUDIO_FORMAT_APTX};
        FormatVector formats2 = {AUDIO_FORMAT_APTX, AUDIO_FORMAT_SBC};
        sp<DeviceDescriptor> a2dp1 =
                new DeviceDescriptor(AUDIO_DEVICE_OUT_BLUETOOTH_A2DP, "A2DP", formats1);
        sp<DeviceDescriptor> a2dp2 =
                new DeviceDescriptor(AUDIO_DEVICE_OUT_BLUETOOTH_A2DP, "A2DP", formats2);
        EXPECT_TRUE(a2dp1->equals(a2dp2));
    }
}

TEST(DeviceDescriptorTest, AudioPortConfigConversion) {
    sp<DeviceDescriptor> device = new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER);

    EXPECT_EQ(AUDIO_PORT_ROLE_SINK, device->getRole());
    EXPECT_EQ(AUDIO_PORT_TYPE_DEVICE, device->getType());

    sp<AudioProfile> profile =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                             SampleRateSet{48000});
    device->addAudioProfile(profile);

    // 1. Test applyAudioPortConfig with valid config
    struct audio_port_config config;
    memset(&config, 0, sizeof(struct audio_port_config));
    config.config_mask = AUDIO_PORT_CONFIG_SAMPLE_RATE | AUDIO_PORT_CONFIG_CHANNEL_MASK |
                         AUDIO_PORT_CONFIG_FORMAT;
    config.sample_rate = 48000;
    config.channel_mask = AUDIO_CHANNEL_OUT_STEREO;
    config.format = AUDIO_FORMAT_PCM_16_BIT;
    config.role = AUDIO_PORT_ROLE_SINK;
    config.type = AUDIO_PORT_TYPE_DEVICE;
    config.ext.device.type = AUDIO_DEVICE_OUT_SPEAKER;

    EXPECT_EQ(NO_ERROR, device->applyAudioPortConfig(&config));

    EXPECT_EQ(48000u, device->getSamplingRate());
    EXPECT_EQ(AUDIO_CHANNEL_OUT_STEREO, device->getChannelMask());
    EXPECT_EQ(AUDIO_FORMAT_PCM_16_BIT, device->getFormat());

    // 2. Test toAudioPortConfig
    struct audio_port_config dstConfig;
    memset(&dstConfig, 0, sizeof(struct audio_port_config));
    device->toAudioPortConfig(&dstConfig);

    EXPECT_EQ(config.config_mask, dstConfig.config_mask);
    EXPECT_EQ(config.sample_rate, dstConfig.sample_rate);
    EXPECT_EQ(config.channel_mask, dstConfig.channel_mask);
    EXPECT_EQ(config.format, dstConfig.format);
    EXPECT_EQ(config.role, dstConfig.role);
    EXPECT_EQ(config.type, dstConfig.type);
    EXPECT_EQ(config.ext.device.type, dstConfig.ext.device.type);
    EXPECT_EQ(device->getModuleHandle(), dstConfig.ext.device.hw_module);

    // 3. Test applyAudioPortConfig with invalid config
    struct audio_port_config invalidConfig = config;
    invalidConfig.sample_rate = 44100;  // Unsupported
    EXPECT_EQ(BAD_VALUE, device->applyAudioPortConfig(&invalidConfig));
}

TEST(DeviceDescriptorTest, AudioPortConversion) {
    std::string tagName = "Speaker Tag";
    std::string address = "speaker_address";
    FormatVector encodedFormats = {AUDIO_FORMAT_PCM_16_BIT};
    sp<DeviceDescriptor> device =
            new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER, tagName, address, encodedFormats);

    sp<HwModule> module = new HwModule("mock_module");
    audio_module_handle_t moduleHandle = 42;
    module->setHandle(moduleHandle);

    EXPECT_FALSE(device->isAttached());
    device->attach(module);
    EXPECT_TRUE(device->isAttached());
    EXPECT_EQ(moduleHandle, device->getModuleHandle());
    EXPECT_NE(AUDIO_PORT_HANDLE_NONE, device->getId());

    // 1. Test toAudioPort(struct audio_port *port)
    {
        struct audio_port port;
        memset(&port, 0, sizeof(struct audio_port));
        device->toAudioPort(&port);

        EXPECT_EQ(device->getId(), port.id);
        EXPECT_EQ(AUDIO_PORT_ROLE_SINK, port.role);
        EXPECT_EQ(AUDIO_PORT_TYPE_DEVICE, port.type);
        EXPECT_EQ(AUDIO_DEVICE_OUT_SPEAKER, port.ext.device.type);
        EXPECT_STREQ(address.c_str(), port.ext.device.address);
        EXPECT_EQ(moduleHandle, port.ext.device.hw_module);
    }

    // 2. Test toAudioPort(struct audio_port_v7 *port)
    {
        struct audio_port_v7 port;
        memset(&port, 0, sizeof(struct audio_port_v7));
        device->toAudioPort(&port);

        EXPECT_EQ(device->getId(), port.id);
        EXPECT_EQ(AUDIO_PORT_ROLE_SINK, port.role);
        EXPECT_EQ(AUDIO_PORT_TYPE_DEVICE, port.type);
        EXPECT_EQ(AUDIO_DEVICE_OUT_SPEAKER, port.ext.device.type);
        EXPECT_STREQ(address.c_str(), port.ext.device.address);
        EXPECT_EQ(moduleHandle, port.ext.device.hw_module);
    }

    // Test detach
    device->detach();
    EXPECT_FALSE(device->isAttached());
    EXPECT_EQ(AUDIO_PORT_HANDLE_NONE, device->getId());
}

TEST(DeviceDescriptorTest, ImportAudioPort) {
    sp<DeviceDescriptor> device = new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER);

    sp<IOProfile> ioProfile = new IOProfile("speaker_profile", AUDIO_PORT_ROLE_SOURCE);
    sp<AudioProfile> dynamicProfile =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                             SampleRateSet{48000});
    dynamicProfile->setDynamicFormat(true);
    ioProfile->addAudioProfile(dynamicProfile);

    EXPECT_TRUE(device->getAudioProfiles().empty());

    device->importAudioPortAndPickAudioProfile(ioProfile);

    EXPECT_FALSE(device->getAudioProfiles().empty());
    EXPECT_TRUE(device->getAudioProfiles().contains(dynamicProfile));

    EXPECT_EQ(48000u, device->getSamplingRate());
    EXPECT_EQ(AUDIO_CHANNEL_OUT_STEREO, device->getChannelMask());
    EXPECT_EQ(AUDIO_FORMAT_PCM_16_BIT, device->getFormat());
}

// Note: This test exposes an unusual approach to reference counting
//       used for preferred configs.
TEST(DeviceDescriptorTest, PreferredConfig) {
    sp<DeviceDescriptor> device = new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER);

    sp<AudioProfile> profile =
            new AudioProfile(AUDIO_FORMAT_PCM_16_BIT, ChannelMaskSet{AUDIO_CHANNEL_OUT_STEREO},
                             SampleRateSet{48000});
    device->addAudioProfile(profile);

    audio_config_base_t preferredConfig;
    preferredConfig.sample_rate = 48000;
    preferredConfig.channel_mask = AUDIO_CHANNEL_OUT_STEREO;
    preferredConfig.format = AUDIO_FORMAT_PCM_16_BIT;

    // 1. Set valid preferred config, the reference count is 0.
    EXPECT_TRUE(device->setPreferredConfig(&preferredConfig));

    struct audio_port_config dstConfig;
    memset(&dstConfig, 0, sizeof(struct audio_port_config));
    device->toAudioPortConfig(&dstConfig);
    EXPECT_TRUE(dstConfig.config_mask & AUDIO_PORT_CONFIG_FORMAT);
    EXPECT_EQ(AUDIO_FORMAT_PCM_16_BIT, dstConfig.format);

    // 2. Set another preferred config (ignored, but increments ref count).
    audio_config_base_t preferredConfig2 = preferredConfig;
    preferredConfig2.sample_rate = 44100;
    EXPECT_TRUE(device->setPreferredConfig(&preferredConfig2));

    memset(&dstConfig, 0, sizeof(struct audio_port_config));
    device->toAudioPortConfig(&dstConfig);
    EXPECT_EQ(48000u, dstConfig.sample_rate);

    // 3. Reset preferred config, because the ref count is back to 0.
    EXPECT_TRUE(device->setPreferredConfig(nullptr));

    memset(&dstConfig, 0, sizeof(struct audio_port_config));
    device->toAudioPortConfig(&dstConfig);
    EXPECT_FALSE(dstConfig.config_mask & AUDIO_PORT_CONFIG_FORMAT);

    // 4. Set invalid preferred config
    audio_config_base_t invalidConfig = preferredConfig;
    invalidConfig.sample_rate = 44100;
    EXPECT_FALSE(device->setPreferredConfig(&invalidConfig));
}

TEST(DeviceVectorTest, BasicOperations) {
    DeviceVector devices;
    EXPECT_TRUE(devices.isEmpty());
    EXPECT_EQ(0u, devices.size());

    sp<DeviceDescriptor> speaker = new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER, "Speaker");
    sp<DeviceDescriptor> headset = new DeviceDescriptor(AUDIO_DEVICE_OUT_WIRED_HEADSET, "Headset");
    sp<DeviceDescriptor> earpiece = new DeviceDescriptor(AUDIO_DEVICE_OUT_EARPIECE, "Earpiece");

    // 1. Test add (Sorted by type: EARPIECE=0x1, SPEAKER=0x2, HEADSET=0x4)
    ssize_t idxSpeaker = devices.add(speaker);
    EXPECT_GE(idxSpeaker, 0);
    EXPECT_EQ(1u, devices.size());
    EXPECT_TRUE(devices.contains(speaker));
    EXPECT_EQ(idxSpeaker, devices.indexOf(speaker));

    ssize_t idxHeadset = devices.add(headset);
    EXPECT_GE(idxHeadset, 0);
    EXPECT_EQ(2u, devices.size());
    EXPECT_TRUE(devices.indexOf(headset) > devices.indexOf(speaker));

    ssize_t idxEarpiece = devices.add(earpiece);
    EXPECT_GE(idxEarpiece, 0);
    EXPECT_EQ(3u, devices.size());
    EXPECT_EQ(0, devices.indexOf(earpiece));

    DeviceTypeSet expectedTypes = {AUDIO_DEVICE_OUT_EARPIECE, AUDIO_DEVICE_OUT_SPEAKER,
                                   AUDIO_DEVICE_OUT_WIRED_HEADSET};
    EXPECT_EQ(expectedTypes, devices.types());

    // 2. Test remove
    EXPECT_GE(devices.remove(speaker), 0);
    EXPECT_EQ(2u, devices.size());
    EXPECT_FALSE(devices.contains(speaker));

    expectedTypes = {AUDIO_DEVICE_OUT_EARPIECE, AUDIO_DEVICE_OUT_WIRED_HEADSET};
    EXPECT_EQ(expectedTypes, devices.types());

    devices.remove(headset);
    devices.remove(earpiece);
    EXPECT_TRUE(devices.isEmpty());
}

TEST(DeviceVectorTest, SearchAndFilter) {
    DeviceVector devices;

    sp<DeviceDescriptor> speaker =
            new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER, "Speaker Tag", "address_speaker");
    sp<DeviceDescriptor> headset =
            new DeviceDescriptor(AUDIO_DEVICE_OUT_WIRED_HEADSET, "Headset Tag", "address_headset");
    sp<DeviceDescriptor> mic =
            new DeviceDescriptor(AUDIO_DEVICE_IN_BUILTIN_MIC, "Mic Tag", "address_mic");
    sp<DeviceDescriptor> submixOut =
            new DeviceDescriptor(AUDIO_DEVICE_OUT_REMOTE_SUBMIX, "Submix Out Tag", "0");
    sp<DeviceDescriptor> submixIn =
            new DeviceDescriptor(AUDIO_DEVICE_IN_REMOTE_SUBMIX, "Submix In Tag", "0");

    sp<HwModule> module = new HwModule("test_module");
    module->setHandle(10);

    speaker->attach(module);
    headset->attach(module);
    mic->attach(module);
    submixOut->attach(module);
    submixIn->attach(module);

    devices.add(speaker);
    devices.add(headset);
    devices.add(mic);
    devices.add(submixOut);
    devices.add(submixIn);

    // 1. Test getDevice(type, address, format)
    EXPECT_EQ(speaker, devices.getDevice(AUDIO_DEVICE_OUT_SPEAKER, String8("address_speaker"),
                                         AUDIO_FORMAT_DEFAULT));
    EXPECT_EQ(headset,
              devices.getDevice(AUDIO_DEVICE_OUT_WIRED_HEADSET, String8(""), AUDIO_FORMAT_DEFAULT));

    // Test format matching
    sp<AudioProfile> profile =
            new AudioProfile(AUDIO_FORMAT_AC3, ChannelMaskSet{}, SampleRateSet{});
    speaker->addAudioProfile(profile);
    EXPECT_EQ(speaker, devices.getDevice(AUDIO_DEVICE_OUT_SPEAKER, String8("wrong_address"),
                                         AUDIO_FORMAT_AC3));

    // 2. Test getDevicesFromTypes
    DeviceTypeSet types = {AUDIO_DEVICE_OUT_SPEAKER, AUDIO_DEVICE_IN_BUILTIN_MIC};
    DeviceVector filtered = devices.getDevicesFromTypes(types);
    EXPECT_EQ(2u, filtered.size());
    EXPECT_TRUE(filtered.contains(speaker));
    EXPECT_TRUE(filtered.contains(mic));

    // 3. Test getDeviceFromId
    EXPECT_EQ(speaker, devices.getDeviceFromId(speaker->getId()));
    EXPECT_EQ(nullptr, devices.getDeviceFromId(AUDIO_PORT_HANDLE_NONE));

    // 4. Test getDeviceFromTagName
    EXPECT_EQ(mic, devices.getDeviceFromTagName("Mic Tag"));

    // 5. Test getDevicesFromHwModule
    EXPECT_EQ(5u, devices.getDevicesFromHwModule(10).size());
    EXPECT_EQ(0u, devices.getDevicesFromHwModule(20).size());

    // 6. Test getFirstDevicesFromTypes / getFirstExistingDevice
    std::vector<audio_devices_t> orderedTypes = {AUDIO_DEVICE_OUT_HDMI, AUDIO_DEVICE_OUT_SPEAKER,
                                                 AUDIO_DEVICE_OUT_WIRED_HEADSET};
    DeviceVector firstDevices = devices.getFirstDevicesFromTypes(orderedTypes);
    EXPECT_EQ(1u, firstDevices.size());
    EXPECT_TRUE(firstDevices.contains(speaker));

    EXPECT_EQ(speaker, devices.getFirstExistingDevice(orderedTypes));

    // 7. Test getDeviceFromDeviceTypeAddr / getDevicesFromDeviceTypeAddrVec
    AudioDeviceTypeAddr speakerAddr(AUDIO_DEVICE_OUT_SPEAKER, "address_speaker");
    EXPECT_EQ(speaker, devices.getDeviceFromDeviceTypeAddr(speakerAddr));

    AudioDeviceTypeAddrVector vec = {
            speakerAddr, AudioDeviceTypeAddr(AUDIO_DEVICE_IN_BUILTIN_MIC, "address_mic")};
    DeviceVector filteredVec = devices.getDevicesFromDeviceTypeAddrVec(vec);
    EXPECT_EQ(2u, filteredVec.size());
    EXPECT_TRUE(filteredVec.contains(speaker));
    EXPECT_TRUE(filteredVec.contains(mic));

    // 8. Test getDeviceForOpening
    DeviceVector outputs;
    outputs.add(speaker);
    outputs.add(headset);
    EXPECT_EQ(speaker, outputs.getDeviceForOpening());

    DeviceVector inputs;
    inputs.add(mic);
    EXPECT_EQ(mic, inputs.getDeviceForOpening());

    inputs.add(submixIn);
    EXPECT_EQ(nullptr, inputs.getDeviceForOpening());

    DeviceVector mixed = outputs;
    mixed.add(mic);
    EXPECT_EQ(nullptr, mixed.getDeviceForOpening());
}

TEST(DeviceVectorTest, TypeAddrVectorConversion) {
    DeviceVector devices;
    sp<DeviceDescriptor> speaker =
            new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER, "Speaker", "address_speaker");
    sp<DeviceDescriptor> mic =
            new DeviceDescriptor(AUDIO_DEVICE_IN_BUILTIN_MIC, "Mic", "address_mic");
    devices.add(speaker);
    devices.add(mic);

    AudioDeviceTypeAddrVector expected = {
            AudioDeviceTypeAddr(AUDIO_DEVICE_OUT_SPEAKER, "address_speaker"),
            AudioDeviceTypeAddr(AUDIO_DEVICE_IN_BUILTIN_MIC, "address_mic")};

    AudioDeviceTypeAddrVector actual = devices.toTypeAddrVector();
    EXPECT_EQ(expected.size(), actual.size());
    EXPECT_EQ(expected, actual);
}

TEST(DeviceVectorTest, AdvancedOperations) {
    sp<DeviceDescriptor> speaker = new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER, "Speaker");
    sp<DeviceDescriptor> headset = new DeviceDescriptor(AUDIO_DEVICE_OUT_WIRED_HEADSET, "Headset");
    sp<DeviceDescriptor> earpiece = new DeviceDescriptor(AUDIO_DEVICE_OUT_EARPIECE, "Earpiece");
    sp<DeviceDescriptor> mic = new DeviceDescriptor(AUDIO_DEVICE_IN_BUILTIN_MIC, "Mic");

    DeviceVector dv1;
    dv1.add(speaker);
    dv1.add(headset);

    // 1. Test contains helpers
    EXPECT_TRUE(dv1.containsDeviceWithType(AUDIO_DEVICE_OUT_SPEAKER));
    EXPECT_FALSE(dv1.containsDeviceWithType(AUDIO_DEVICE_OUT_EARPIECE));

    DeviceTypeSet types = {AUDIO_DEVICE_OUT_EARPIECE, AUDIO_DEVICE_OUT_SPEAKER};
    EXPECT_TRUE(dv1.containsDeviceAmongTypes(types));

    EXPECT_FALSE(dv1.onlyContainsDevicesWithType(AUDIO_DEVICE_OUT_SPEAKER));

    DeviceVector dvSpeakerOnly;
    dvSpeakerOnly.add(speaker);
    EXPECT_TRUE(dvSpeakerOnly.onlyContainsDevicesWithType(AUDIO_DEVICE_OUT_SPEAKER));
    EXPECT_TRUE(dvSpeakerOnly.onlyContainsDevice(speaker));

    // 2. Test containsAtLeastOne / containsAllDevices
    DeviceVector dv2;
    dv2.add(speaker);
    dv2.add(earpiece);

    EXPECT_TRUE(dv1.containsAtLeastOne(dv2));
    EXPECT_FALSE(dv1.containsAllDevices(dv2));

    DeviceVector dv3;
    dv3.add(speaker);
    EXPECT_TRUE(dv1.containsAllDevices(dv3));

    // 3. Test filter with predicate
    DeviceVector dvMixed = dv1;
    dvMixed.add(mic);

    auto isOutput = [](const sp<DeviceDescriptor>& device) {
        return audio_is_output_device(device->type());
    };
    DeviceVector filtered = dvMixed.filter(isOutput);
    EXPECT_EQ(2u, filtered.size());
    EXPECT_FALSE(filtered.contains(mic));

    // 4. Test merge
    DeviceVector dvMerge;
    dvMerge.add(speaker);

    DeviceVector dvToMerge;
    dvToMerge.add(headset);
    dvToMerge.add(earpiece);

    dvMerge.merge(dvToMerge);
    EXPECT_EQ(3u, dvMerge.size());
    EXPECT_TRUE(dvMerge.contains(headset));
    EXPECT_TRUE(dvMerge.contains(earpiece));

    // 5. Test operator== / operator!=
    DeviceVector dvEqual1;
    dvEqual1.add(speaker);
    dvEqual1.add(headset);

    DeviceVector dvEqual2;
    dvEqual2.add(headset);
    dvEqual2.add(speaker);

    EXPECT_TRUE(dvEqual1 == dvEqual2);
    EXPECT_FALSE(dvEqual1 != dvEqual2);

    dvEqual2.remove(speaker);
    EXPECT_FALSE(dvEqual1 == dvEqual2);
    EXPECT_TRUE(dvEqual1 != dvEqual2);

    // 6. Test replaceDevicesByType
    DeviceVector dvReplace;
    dvReplace.add(speaker);
    dvReplace.add(headset);

    DeviceVector dvAdd;
    dvAdd.add(earpiece);

    dvReplace.replaceDevicesByType(AUDIO_DEVICE_OUT_SPEAKER, dvAdd);
    EXPECT_FALSE(dvReplace.contains(speaker));
    EXPECT_TRUE(dvReplace.contains(earpiece));
    EXPECT_TRUE(dvReplace.contains(headset));
}

TEST(DeviceVectorTest, UtilityMethods) {
    sp<DeviceDescriptor> speaker =
            new DeviceDescriptor(AUDIO_DEVICE_OUT_SPEAKER, "Speaker", "addr1");
    sp<DeviceDescriptor> headset =
            new DeviceDescriptor(AUDIO_DEVICE_OUT_WIRED_HEADSET, "Headset", "");
    sp<DeviceDescriptor> earpiece =
            new DeviceDescriptor(AUDIO_DEVICE_OUT_EARPIECE, "Earpiece", "addr2");

    DeviceVector devices;
    devices.add(headset);
    devices.add(speaker);
    devices.add(earpiece);

    // 1. Test getFirstValidAddress (Sorted: EARPIECE(addr2), SPEAKER(addr1), HEADSET(""))
    EXPECT_EQ(String8("addr2"), devices.getFirstValidAddress());

    DeviceVector dvNoAddr;
    dvNoAddr.add(headset);
    EXPECT_EQ(String8(""), dvNoAddr.getFirstValidAddress());

    // 2. Test areAllDevicesAttached
    EXPECT_FALSE(devices.areAllDevicesAttached());

    sp<HwModule> module = new HwModule("test_module");
    for (const auto& device : devices) {
        device->attach(module);
    }
    EXPECT_TRUE(devices.areAllDevicesAttached());
}
