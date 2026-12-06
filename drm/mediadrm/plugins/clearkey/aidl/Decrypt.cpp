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

#include "Decrypt.h"

namespace aidl {
namespace android {
namespace hardware {
namespace drm {
namespace clearkey {

Decrypt::Decrypt(const ::android::sp<clearkeydrm::Session>& session,
                 const std::shared_ptr<CryptoPlugin>& plugin,
                 const std::vector<uint8_t>& keyId)
    : mSession(session), mPlugin(plugin), mBoundKeyId(keyId) {
}

::ndk::ScopedAStatus Decrypt::setSharedBufferBase(const SharedBuffer& in_base) {
    return mPlugin->setSharedBufferBase(in_base);
}

::ndk::ScopedAStatus Decrypt::decrypt(const DecryptArgs& in_args, int32_t* _aidl_return) {
    if (in_args.keyId != mBoundKeyId) {
        return ::ndk::ScopedAStatus::fromServiceSpecificError(
                static_cast<int32_t>(Status::ERROR_DRM_CANNOT_HANDLE));
    }
    if (in_args.subSamples.empty()) {
        return ::ndk::ScopedAStatus::fromServiceSpecificError(
                static_cast<int32_t>(Status::CANNOT_DECRYPT_ZERO_SUBSAMPLES));
    }
    return mPlugin->decrypt(in_args, _aidl_return);
}

}  // namespace clearkey
}  // namespace drm
}  // namespace hardware
}  // namespace android
}  // namespace aidl
