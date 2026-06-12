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

namespace android {
namespace test {

// Module Names
inline constexpr char kPrimaryModuleName[] = "primary";
inline constexpr char kBluetoothModuleName[] = "bluetooth";
inline constexpr char kRemoteSubmixModuleName[] = "r_submix";

// Port Names
inline constexpr char kPrimaryOutputPortName[] = "primary output";
inline constexpr char kPrimaryInputPortName[] = "primary input";
inline constexpr char kSpeakerPortName[] = "Speaker";
inline constexpr char kBuiltInMicPortName[] = "Built-In Mic";
inline constexpr char kA2dpSwOutputPortName[] = "a2dp_sw_output";
inline constexpr char kBtA2dpOutPortName[] = "BTS A2DP Out";
inline constexpr char kRSubmixOutputPortName[] = "r_submix output";
inline constexpr char kRSubmixInputPortName[] = "r_submix input";
inline constexpr char kRemoteSubmixOutPortName[] = "Remote Submix Out";
inline constexpr char kRemoteSubmixInPortName[] = "Remote Submix In";

// Connection Types
inline constexpr char kBtA2dpConnection[] = "bt-a2dp";
inline constexpr char kVirtualConnection[] = "virtual";

// Device Addresses
inline constexpr char kRemoteSubmixAddress[] = "0";

// Engine Config: Volume Groups (Shared/Coupled)
inline constexpr char kNavVolGroupName[] = "navvol";
inline constexpr char kEntertainmentGroupName[] = "entertainment";

// Engine Config: Product Strategies
inline constexpr char kOemTrafficAnnouncementStrategyName[] = "oem_traffic_announcement";
inline constexpr char kMusicStrategyName[] = "music";

// Engine Config: Vendor Tags
inline constexpr char kOemTxTag[] = "VX_OEM=TA";

// Engine Config: Product Strategy IDs
inline constexpr int32_t kOemTrafficAnnouncementStrategyId = 1000;
inline constexpr int32_t kMusicStrategyId = 1008;

// Engine Config: Volume Group Index Min/Max
inline constexpr int32_t kVolumeIndexMin = 0;
inline constexpr int32_t kVolumeIndexMinNav = 5;
inline constexpr int32_t kVolumeIndexMax = 40;

// Engine Config: Curve Point Attenuation (in millibels)
inline constexpr int32_t kSpeakerAttenuationPoint0 = -8400;
inline constexpr int32_t kSpeakerAttenuationPoint40 = -211;

// Engine Config: Audio Zones
inline constexpr int32_t kDefaultAudioZoneId = 0;
inline constexpr int32_t kTestAudioZone1 = 1;

} // namespace test
} // namespace android
