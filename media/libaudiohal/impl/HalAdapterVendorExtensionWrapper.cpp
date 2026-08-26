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

#define LOG_TAG "AudioHalVendorExtWrap"

#include "HalAdapterVendorExtensionWrapper.h"

#include <android-base/logging.h>
#include <android-base/properties.h>
#include <android/binder_manager.h>
#include <audioparameterparser/ParameterParser.h>
#include <utils/Log.h>

namespace android {

using ::aidl::android::hardware::audio::core::VendorParameter;
using ::aidl::android::media::audio::IHalAdapterVendorExtension;
using ParameterScope = ::aidl::android::media::audio::IHalAdapterVendorExtension::ParameterScope;

std::shared_ptr<IHalAdapterVendorExtension>
HalAdapterVendorExtensionWrapper::getFallbackService_l() {
    if (mFallbackVendorExt == nullptr) {
        mFallbackVendorExt =
                ndk::SharedRefBase::make<::vendor::audio::parserservice::ParameterParser>();
    }
    return mFallbackVendorExt;
}

std::shared_ptr<IHalAdapterVendorExtension> HalAdapterVendorExtensionWrapper::getService(
        bool reset) {
    if (!reset) {
        std::lock_guard l(mLock);
        if (mVendorExt.has_value()) {
            return mVendorExt.value() != nullptr ? mVendorExt.value() : getFallbackService_l();
        }
    }

    std::shared_ptr<IHalAdapterVendorExtension> newExt = nullptr;
    if (::android::base::GetBoolProperty("ro.audio.ihaladaptervendorextension_enabled", false)) {
        auto serviceName = std::string(IHalAdapterVendorExtension::descriptor) + "/default";
        // Note: never use `AServiceManager_isDeclared`. The `IHalAdapterVendorExtension` is
        //       a system-side interface, it is not registered in VINTF.
        newExt = IHalAdapterVendorExtension::fromBinder(
                ndk::SpAIBinder(AServiceManager_waitForService(serviceName.c_str())));
        if (newExt != nullptr) {
            ALOGI("%s: Connected to %s", __func__, serviceName.c_str());
        }
    }

    std::lock_guard l(mLock);
    if (!reset && mVendorExt.has_value()) {
        return mVendorExt.value() != nullptr ? mVendorExt.value() : getFallbackService_l();
    }
    mVendorExt = newExt;
    if (newExt != nullptr) {
        return newExt;
    }
    return getFallbackService_l();
}

template<typename F>
::ndk::ScopedAStatus HalAdapterVendorExtensionWrapper::callWithRetryOnCrash(F method) {
    constexpr int kMaxAttempts = 2;
    ::ndk::ScopedAStatus status = ::ndk::ScopedAStatus::ok();
    for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
        auto service = getService(attempt > 0 /* reset */);
        if (service == nullptr) {
            ALOGW("%s: vendor extension service is null, returning STATUS_NO_INIT", __func__);
            return ::ndk::ScopedAStatus::fromStatus(STATUS_NO_INIT);
        }
        status = method(service);
        if (status.getStatus() == STATUS_DEAD_OBJECT) {
            ALOGW("%s: remote vendor extension service died, retrying (attempt %d)",
                  __func__, attempt + 1);
        } else {
            break;
        }
    }
    return status;
}

::ndk::ScopedAStatus HalAdapterVendorExtensionWrapper::parseVendorParameterIds(
        const ParameterScope& in_scope, const std::string& in_rawKeys,
        std::vector<std::string>* _aidl_return) {
    if (_aidl_return == nullptr) {
        return ::ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
    }
    return callWithRetryOnCrash([&](const auto& service) {
        _aidl_return->clear();
        return service->parseVendorParameterIds(in_scope, in_rawKeys, _aidl_return);
    });
}

::ndk::ScopedAStatus HalAdapterVendorExtensionWrapper::parseVendorParameters(
        const ParameterScope& in_scope, const std::string& in_rawKeysAndValues,
        std::vector<VendorParameter>* out_syncParameters,
        std::vector<VendorParameter>* out_asyncParameters) {
    if (out_syncParameters == nullptr || out_asyncParameters == nullptr) {
        return ::ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
    }
    return callWithRetryOnCrash([&](const auto& service) {
        out_syncParameters->clear();
        out_asyncParameters->clear();
        return service->parseVendorParameters(
                in_scope, in_rawKeysAndValues, out_syncParameters, out_asyncParameters);
    });
}

::ndk::ScopedAStatus HalAdapterVendorExtensionWrapper::parseBluetoothA2dpReconfigureOffload(
        const std::string& in_rawValue,
        std::vector<VendorParameter>* _aidl_return) {
    if (_aidl_return == nullptr) {
        return ::ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
    }
    return callWithRetryOnCrash([&](const auto& service) {
        _aidl_return->clear();
        return service->parseBluetoothA2dpReconfigureOffload(in_rawValue, _aidl_return);
    });
}

::ndk::ScopedAStatus HalAdapterVendorExtensionWrapper::parseBluetoothLeReconfigureOffload(
        const std::string& in_rawValue,
        std::vector<VendorParameter>* _aidl_return) {
    if (_aidl_return == nullptr) {
        return ::ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
    }
    return callWithRetryOnCrash([&](const auto& service) {
        _aidl_return->clear();
        return service->parseBluetoothLeReconfigureOffload(in_rawValue, _aidl_return);
    });
}

::ndk::ScopedAStatus HalAdapterVendorExtensionWrapper::processVendorParameters(
        const ParameterScope& in_scope, const std::vector<VendorParameter>& in_parameters,
        std::string* _aidl_return) {
    if (_aidl_return == nullptr) {
        return ::ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_ARGUMENT);
    }
    return callWithRetryOnCrash([&](const auto& service) {
        _aidl_return->clear();
        return service->processVendorParameters(in_scope, in_parameters, _aidl_return);
    });
}

}  // namespace android
