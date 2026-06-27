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
//#define LOG_NDEBUG 0
#define LOG_TAG "InjectedSessionParamManager"

#include "InjectedSessionParamManager.h"

namespace android {

status_t InjectedSessionParamManager::canInjectAndSetTokenLocked(
        const sp<hardware::camera2::ICameraInjectionToken>& token) {
    if (token == nullptr) {
        ALOGE("%s: token is nullptr", __FUNCTION__);
        return BAD_VALUE;
    }
    if (mCameraInjectionToken == nullptr) {
        mCameraInjectionToken = IInterface::asBinder(token);
        mCameraInjectionToken->linkToDeath(this);
    }

    // Only one client should be able to inject session parameters in the
    // whole system. Protect against multiple clients trying to do this
    // while one client has taken that responsibility.
    if (mCameraInjectionToken != IInterface::asBinder(token)) {
        ALOGE("%s: Stale call injecting session parameters", __FUNCTION__);
        return INVALID_OPERATION;
    }

    return OK;
}

status_t InjectedSessionParamManager::canInjectAndSetToken(
        const sp<hardware::camera2::ICameraInjectionToken>& token) {
    std::lock_guard<std::mutex> l(mLock);
    return canInjectAndSetTokenLocked(token);
}

status_t InjectedSessionParamManager::setSessionParam(
        const sp<hardware::camera2::ICameraInjectionToken>& token,
        userid_t userId, const std::string& cameraId,
        const std::string& packageName,
        const CameraMetadata& sessionParams) {
    if (packageName.empty()) {
        return BAD_VALUE;
    }
    ALOGV("%s: %s cameraId: %s", __FUNCTION__,
            packageName.c_str(), cameraId.c_str());
    std::lock_guard<std::mutex> l(mLock);

    status_t res = canInjectAndSetTokenLocked(token);
    if (res != OK) {
        return res;
    }

    InjectionKey key{.userId = userId, .cameraId = cameraId, .packageName = packageName};
    mSessionParamMapping[key] = sessionParams;
    return OK;
}

status_t InjectedSessionParamManager::clearSessionParam(
        const sp<hardware::camera2::ICameraInjectionToken>& token,
        userid_t userId, const std::string& cameraId,
        const std::string& packageName) {
    if (packageName.empty()) {
        return BAD_VALUE;
    }
    ALOGV("%s: %s cameraId: %s", __FUNCTION__,
            packageName.c_str(), cameraId.c_str());
    std::lock_guard<std::mutex> l(mLock);

    status_t res = canInjectAndSetTokenLocked(token);
    if (res != OK) {
        return res;
    }

    InjectionKey key{.userId = userId, .cameraId = cameraId, .packageName = packageName};
    // TODO(b/447634260): If there are no more entries in the cache, we should likely
    // stop listening for death notifications and remove the stored tokens.
    mSessionParamMapping.erase(key);
    return OK;
}

// For testing only
void InjectedSessionParamManager::clearState() {
    std::lock_guard<std::mutex> l(mLock);
    mCameraInjectionToken.clear();
    mSessionParamMapping.clear();
}

void InjectedSessionParamManager::binderDied(const android::wp<android::IBinder>& who) {
    ALOGV("%s", __FUNCTION__);
    std::lock_guard<std::mutex> l(mLock);
    if (mCameraInjectionToken == nullptr || mCameraInjectionToken != who) {
        // death notification for some other client ?
        return;
    }
    mCameraInjectionToken.clear();
    // Clear all cached session parameters for all clients
    mSessionParamMapping.clear();
}

bool InjectedSessionParamManager::getSessionParam(
        userid_t userId, const std::string& cameraId, const std::string& packageName,
        CameraMetadata* sessionParams) {
    ALOGV("%s: %s cameraId: %s, userId: %d", __FUNCTION__,
            packageName.c_str(), cameraId.c_str(), userId);
    if (sessionParams == nullptr) {
        return false;
    }
    std::lock_guard<std::mutex> l(mLock);
    InjectionKey key{.userId = userId, .cameraId = cameraId, .packageName = packageName};
    auto it = mSessionParamMapping.find(key);
    if (it != mSessionParamMapping.end()) {
        *sessionParams = it->second;
        return true;
    }
    ALOGV("%s: No injected session parameters found for %s cameraId: %s, userId: %d",
            __FUNCTION__,
            packageName.c_str(), cameraId.c_str(), userId);
    return false;
}

}  // namespace android