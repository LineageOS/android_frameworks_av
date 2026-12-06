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
#include <set>
#include <cutils/multiuser.h>
#include <utils/Log.h>
#include <mutex>
#include <map>

#include <android/hardware/camera2/ICameraInjectionToken.h>

#include "binder/IBinder.h"
#include "camera/CameraMetadata.h"

namespace android {


// This class manages the state of injected session parameters that persist
// as long as an injection session is active.
class InjectedSessionParamManager : public virtual IBinder::DeathRecipient {
public:
    InjectedSessionParamManager() = default;
    ~InjectedSessionParamManager() = default;

    // Check whether the client with the given token can legally inject session parameters
    // or not
    status_t canInjectAndSetToken(
            const sp<hardware::camera2::ICameraInjectionToken>& token);

    // Cache injected session parameters for a particular <userId, cameraId, packageName> tuple
    status_t setSessionParam(
            const sp<hardware::camera2::ICameraInjectionToken>& token,
            userid_t userId, const std::string& cameraId,
            const std::string& packageName,
            const CameraMetadata& sessionParams);

    // Clear cached injected session parameters for a particular <userId, cameraId, packageName>
    // tuple
    status_t clearSessionParam(
            const sp<hardware::camera2::ICameraInjectionToken>& token,
            userid_t userId, const std::string& cameraId,
            const std::string& packageName);

    // For testing only
    void clearState();

    // Get injected session parameters for a given client if they exist
    // If they exist, they are copied into sessionParams
    // Returns false if no injected session parameters exist for the client
    bool getSessionParam(userid_t userId,
            const std::string& cameraId,
            const std::string& packageName,
            CameraMetadata *sessionParams);

    // This is called when the remote binder dies
    virtual void binderDied(const android::wp<android::IBinder>& who) override;
private:

    struct InjectionKey {
        userid_t userId;
        std::string cameraId;
        std::string packageName;
        auto operator<=>(const InjectionKey&) const = default;
    };

    // Expects mLock to be held
    status_t canInjectAndSetTokenLocked(
            const sp<hardware::camera2::ICameraInjectionToken>& token);

    std::mutex mLock;
    // Key: <userId, cameraId, packageName> -> injected session parameters
    std::map<InjectionKey, CameraMetadata> mSessionParamMapping;
    // Binder to identify the client injecting the session parameters
    // Also used to watch for death notifications
    sp<android::IBinder> mCameraInjectionToken;
}; // class InjectedSessionParamManager
} // namespace android
