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

#include <aidl/android/hardware/drm/BnDecrypt.h>
#include <android-base/thread_annotations.h>
#include <map>
#include <vector>
#include "CryptoPlugin.h"
#include "Session.h"

namespace aidl {
namespace android {
namespace hardware {
namespace drm {
namespace clearkey {

class Decrypt : public BnDecrypt {
  public:
    Decrypt(const ::android::sp<clearkeydrm::Session>& session,
            const std::shared_ptr<CryptoPlugin>& plugin,
            const std::vector<uint8_t>& keyId = {});
    virtual ~Decrypt() = default;

    ::ndk::ScopedAStatus setSharedBufferBase(const SharedBuffer& in_base) override;
    ::ndk::ScopedAStatus decrypt(const DecryptArgs& in_args, int32_t* _aidl_return) override;

  private:
    const ::android::sp<clearkeydrm::Session> mSession;
    const std::shared_ptr<CryptoPlugin> mPlugin;
    const std::vector<uint8_t> mBoundKeyId;
};

}  // namespace clearkey
}  // namespace drm
}  // namespace hardware
}  // namespace android
}  // namespace aidl
