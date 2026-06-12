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

#include "AudioAidlTestConfigs.h"
#include "AudioAidlTestConstants.h"

namespace android {

using namespace media::audio::common;

// static
AudioFormatDescription AudioAidlTestConfigs::createPcmFormat(PcmType pcmType) {
    AudioFormatDescription format;
    format.type = AudioFormatType::PCM;
    format.pcm = pcmType;
    return format;
}

// static
AudioChannelLayout AudioAidlTestConfigs::createChannelLayout(int32_t layoutMask) {
    return AudioChannelLayout::make<AudioChannelLayout::Tag::layoutMask>(layoutMask);
}

// static
AudioProfile AudioAidlTestConfigs::createProfile(
        const AudioFormatDescription& format,
        const std::vector<AudioChannelLayout>& channelMasks,
        const std::vector<int32_t>& sampleRates) {
    AudioProfile profile;
    profile.format = format;
    profile.channelMasks = channelMasks;
    profile.sampleRates = sampleRates;
    return profile;
}

// static
AudioPort AudioAidlTestConfigs::createPort(
        int32_t id, const std::string& name,
        const std::vector<AudioProfile>& profiles,
        const AudioIoFlags& flags,
        const AudioPortExt& ext) {
    AudioPort port;
    port.id = id;
    port.name = name;
    port.profiles = profiles;
    port.flags = flags;
    port.ext = ext;
    return port;
}

// static
AudioPort AudioAidlTestConfigs::createDevicePort(
        int32_t id, const std::string& name, AudioDeviceType type,
        bool isInput,
        const std::string& connection, int32_t flags, const std::string& address,
        const std::vector<AudioFormatDescription>& encodedFormats,
        const std::vector<AudioProfile>& profiles) {
    AudioPortDeviceExt deviceExt;
    deviceExt.device.type.type = type;
    deviceExt.device.type.connection = connection;
    if (!address.empty()) {
        deviceExt.device.address = AudioDeviceAddress::make<AudioDeviceAddress::Tag::id>(address);
    }
    deviceExt.flags = flags;
    deviceExt.encodedFormats = encodedFormats;

    AudioPortExt ext = AudioPortExt::make<AudioPortExt::Tag::device>(deviceExt);

    AudioIoFlags ioFlags;
    if (isInput) {
        ioFlags = AudioIoFlags::make<AudioIoFlags::Tag::input>(0);
    } else {
        ioFlags = AudioIoFlags::make<AudioIoFlags::Tag::output>(0);
    }

    return createPort(id, name, profiles, ioFlags, ext);
}

// static
AudioPort AudioAidlTestConfigs::createMixPort(
        int32_t id, const std::string& name, const AudioIoFlags& flags,
        const std::vector<AudioProfile>& profiles,
        int32_t maxOpenCount, int32_t maxActiveCount) {
    AudioPortMixExt mixExt;
    mixExt.maxOpenStreamCount = maxOpenCount;
    mixExt.maxActiveStreamCount = maxActiveCount;

    AudioPortExt ext = AudioPortExt::make<AudioPortExt::Tag::mix>(mixExt);

    return createPort(id, name, profiles, flags, ext);
}

// static
media::AudioRoute AudioAidlTestConfigs::createRoute(
        const std::vector<int32_t>& sourcePortIds, int32_t sinkPortId, bool isExclusive) {
    media::AudioRoute route;
    route.sourcePortIds = sourcePortIds;
    route.sinkPortId = sinkPortId;
    route.isExclusive = isExclusive;
    return route;
}

// static
media::AudioHwModule AudioAidlTestConfigs::createModule(
        const std::string& name,
        const std::vector<AudioPort>& ports,
        const std::vector<media::AudioRoute>& routes,
        int32_t handle) {
    media::AudioHwModule module;
    module.name = name;
    module.ports = ports;
    module.routes = routes;
    module.handle = handle;
    return module;
}

// static
media::AudioPolicyConfig AudioAidlTestConfigs::createConfig(
        const std::vector<media::AudioHwModule>& modules) {
    media::AudioPolicyConfig config;
    config.modules = modules;
    return config;
}

// static
media::AudioPolicyConfig AudioAidlTestConfigs::createPrimaryOnlyConfig() {
    auto format = createPcmFormat(PcmType::INT_16_BIT);
    auto outLayout = createChannelLayout(AudioChannelLayout::LAYOUT_STEREO);
    auto inLayout = createChannelLayout(AudioChannelLayout::LAYOUT_STEREO);

    auto outProfile = createProfile(format, {outLayout}, {48000});
    auto inProfile = createProfile(format, {inLayout}, {48000});

    int32_t nextPortId = 1;

    AudioIoFlags outFlags;
    outFlags = AudioIoFlags::make<AudioIoFlags::Tag::output>(
            1 << static_cast<int>(AudioOutputFlags::PRIMARY));
    auto outMixPort = createMixPort(
            nextPortId++, test::kPrimaryOutputPortName, outFlags, {outProfile});

    AudioIoFlags inFlags;
    inFlags = AudioIoFlags::make<AudioIoFlags::Tag::input>(0);
    auto inMixPort = createMixPort(
            nextPortId++, test::kPrimaryInputPortName, inFlags, {inProfile});

    auto outDevicePort = createDevicePort(
            nextPortId++, test::kSpeakerPortName, AudioDeviceType::OUT_SPEAKER,
            false /*isInput*/, "", 1 << AudioPortDeviceExt::FLAG_INDEX_DEFAULT_DEVICE);

    auto inDevicePort = createDevicePort(
            nextPortId++, test::kBuiltInMicPortName, AudioDeviceType::IN_MICROPHONE,
            true /*isInput*/, "");

    auto outRoute = createRoute({outMixPort.id}, outDevicePort.id);
    auto inRoute = createRoute({inDevicePort.id}, inMixPort.id);

    auto module = createModule(
            test::kPrimaryModuleName, {outMixPort, inMixPort, outDevicePort, inDevicePort},
            {outRoute, inRoute});

    return createConfig({module});
}

// static
media::AudioPolicyConfig AudioAidlTestConfigs::createBluetoothConfig() {
    // Minimal Primary Module
    auto formatPcm16 = createPcmFormat(PcmType::INT_16_BIT);
    auto layoutStereo = createChannelLayout(AudioChannelLayout::LAYOUT_STEREO);
    auto profilePcm16Stereo48 = createProfile(formatPcm16, {layoutStereo}, {48000});

    int32_t nextPortId = 1;

    AudioIoFlags outPrimaryFlags;
    outPrimaryFlags = AudioIoFlags::make<AudioIoFlags::Tag::output>(
            1 << static_cast<int>(AudioOutputFlags::PRIMARY));
    auto outPrimaryMixPort = createMixPort(
            nextPortId++, test::kPrimaryOutputPortName, outPrimaryFlags, {profilePcm16Stereo48});

    auto outSpeakerPort = createDevicePort(
            nextPortId++, test::kSpeakerPortName, AudioDeviceType::OUT_SPEAKER, false, "",
            1 << AudioPortDeviceExt::FLAG_INDEX_DEFAULT_DEVICE);

    auto routeSpeaker = createRoute({outPrimaryMixPort.id}, outSpeakerPort.id);

    auto primaryModule = createModule(
            test::kPrimaryModuleName, {outPrimaryMixPort, outSpeakerPort}, {routeSpeaker});

    // Bluetooth Module
    auto outBtSwMixPort = createMixPort(nextPortId++, test::kA2dpSwOutputPortName,
            AudioIoFlags::make<AudioIoFlags::Tag::output>(0), {profilePcm16Stereo48});

    auto outBtsA2dpPort = createDevicePort(
            nextPortId++, test::kBtA2dpOutPortName, AudioDeviceType::OUT_DEVICE, false,
            test::kBtA2dpConnection, 0, "", {}, {profilePcm16Stereo48});

    auto routeBtsA2dp = createRoute({outBtSwMixPort.id}, outBtsA2dpPort.id);

    auto bluetoothModule = createModule(
            test::kBluetoothModuleName, {outBtSwMixPort, outBtsA2dpPort}, {routeBtsA2dp});

    return createConfig({primaryModule, bluetoothModule});
}

// static
media::AudioPolicyConfig AudioAidlTestConfigs::createRemoteSubmixConfig() {
    // Minimal Primary Module
    auto formatPcm16 = createPcmFormat(PcmType::INT_16_BIT);
    auto layoutStereo = createChannelLayout(AudioChannelLayout::LAYOUT_STEREO);
    auto profilePcm16Stereo48 = createProfile(formatPcm16, {layoutStereo}, {48000});

    int32_t nextPortId = 1;

    AudioIoFlags outPrimaryFlags;
    outPrimaryFlags = AudioIoFlags::make<AudioIoFlags::Tag::output>(
            1 << static_cast<int>(AudioOutputFlags::PRIMARY));
    auto outPrimaryMixPort = createMixPort(
            nextPortId++, test::kPrimaryOutputPortName, outPrimaryFlags, {profilePcm16Stereo48});

    auto outSpeakerPort = createDevicePort(
            nextPortId++, test::kSpeakerPortName, AudioDeviceType::OUT_SPEAKER, false, "",
            1 << AudioPortDeviceExt::FLAG_INDEX_DEFAULT_DEVICE);

    auto routeSpeaker = createRoute({outPrimaryMixPort.id}, outSpeakerPort.id);

    auto primaryModule = createModule(
            test::kPrimaryModuleName, {outPrimaryMixPort, outSpeakerPort}, {routeSpeaker});

    // Remote Submix Module
    auto outRSubmixMixPort = createMixPort(nextPortId++, test::kRSubmixOutputPortName,
            AudioIoFlags::make<AudioIoFlags::Tag::output>(0), {profilePcm16Stereo48});
    auto inRSubmixMixPort = createMixPort(nextPortId++, test::kRSubmixInputPortName,
            AudioIoFlags::make<AudioIoFlags::Tag::input>(0), {profilePcm16Stereo48});

    auto outRSubmixPort = createDevicePort(
            nextPortId++, test::kRemoteSubmixOutPortName, AudioDeviceType::OUT_SUBMIX, false,
            test::kVirtualConnection);
    auto inRSubmixPort = createDevicePort(
            nextPortId++, test::kRemoteSubmixInPortName, AudioDeviceType::IN_SUBMIX, true,
            test::kVirtualConnection, 0, test::kRemoteSubmixAddress); // Attached (has address)

    auto routeRSubmixOut = createRoute({outRSubmixMixPort.id}, outRSubmixPort.id);
    auto routeRSubmixIn = createRoute({inRSubmixPort.id}, inRSubmixMixPort.id);

    auto rSubmixModule = createModule(
            test::kRemoteSubmixModuleName,
            {outRSubmixMixPort, inRSubmixMixPort, outRSubmixPort, inRSubmixPort},
            {routeRSubmixOut, routeRSubmixIn});

    return createConfig({primaryModule, rSubmixModule});
}

} // namespace android
