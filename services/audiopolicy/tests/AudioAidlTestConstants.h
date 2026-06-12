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

} // namespace test
} // namespace android
