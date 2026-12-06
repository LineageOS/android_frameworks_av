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

#include "DecryptFactory.h"
#include <cstring>
#include "Decrypt.h"
#include "CryptoPlugin.h"
#include "SessionLibrary.h"

namespace aidl {
namespace android {
namespace hardware {
namespace drm {
namespace clearkey {

::ndk::ScopedAStatus DecryptFactory::initialize() {
    std::lock_guard<std::mutex> lock(mMutex);
    mInitialized = true;
    return ::ndk::ScopedAStatus::ok();
}

::ndk::ScopedAStatus DecryptFactory::terminate() {
    std::lock_guard<std::mutex> lock(mMutex);
    mInitialized = false;
    return ::ndk::ScopedAStatus::ok();
}

::ndk::ScopedAStatus DecryptFactory::openSession(std::vector<uint8_t>* _aidl_return) {
    std::lock_guard<std::mutex> lock(mMutex);
    if (!mInitialized) {
        return ::ndk::ScopedAStatus::fromServiceSpecificError(
                static_cast<int32_t>(Status::ERROR_DRM_CANNOT_HANDLE));
    }
    auto session = clearkeydrm::SessionLibrary::get()->createSession();
    *_aidl_return = session->sessionId();
    return ::ndk::ScopedAStatus::ok();
}

::ndk::ScopedAStatus DecryptFactory::closeSession(const std::vector<uint8_t>& in_sessionId) {
    std::lock_guard<std::mutex> lock(mMutex);
    auto session = clearkeydrm::SessionLibrary::get()->findSession(in_sessionId);
    if (!session.get()) {
        return ::ndk::ScopedAStatus::fromServiceSpecificError(
                static_cast<int32_t>(Status::ERROR_DRM_SESSION_NOT_OPENED));
    }
    clearkeydrm::SessionLibrary::get()->destroySession(session);
    return ::ndk::ScopedAStatus::ok();
}

::ndk::ScopedAStatus DecryptFactory::getDecryptChannel(const OpenDecryptChannelArgs& in_args,
                                                       std::shared_ptr<IDecrypt>* _aidl_return) {
    std::lock_guard<std::mutex> lock(mMutex);
    if (!in_args.keyId.empty() && in_args.keyId.size() != 16) {
        return ::ndk::ScopedAStatus::fromServiceSpecificError(
                static_cast<int32_t>(Status::BAD_VALUE));
    }
    auto session = clearkeydrm::SessionLibrary::get()->findSession(in_args.sessionId);
    if (!session.get()) {
        return ::ndk::ScopedAStatus::fromServiceSpecificError(
                static_cast<int32_t>(Status::ERROR_DRM_SESSION_NOT_OPENED));
    }
    auto plugin = ::ndk::SharedRefBase::make<CryptoPlugin>(in_args.sessionId);
    if (plugin->getInitStatus() != Status::OK) {
        return ::ndk::ScopedAStatus::fromServiceSpecificError(
                static_cast<int32_t>(plugin->getInitStatus()));
    }
    *_aidl_return = ::ndk::SharedRefBase::make<Decrypt>(session, plugin, in_args.keyId);
    return ::ndk::ScopedAStatus::ok();
}

}  // namespace clearkey
}  // namespace drm
}  // namespace hardware
}  // namespace android
}  // namespace aidl
