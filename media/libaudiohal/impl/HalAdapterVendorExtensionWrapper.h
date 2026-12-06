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

#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include <aidl/android/hardware/audio/core/VendorParameter.h>
#include <aidl/android/media/audio/BnHalAdapterVendorExtension.h>
#include <aidl/android/media/audio/IHalAdapterVendorExtension.h>
#include <android-base/thread_annotations.h>

namespace android {

class HalAdapterVendorExtensionWrapper :
            public ::aidl::android::media::audio::BnHalAdapterVendorExtension {
  public:
    HalAdapterVendorExtensionWrapper() = default;

    ::ndk::ScopedAStatus parseVendorParameterIds(
            const ParameterScope& in_scope, const std::string& in_rawKeys,
            std::vector<std::string>* _aidl_return) override;

    ::ndk::ScopedAStatus parseVendorParameters(
            const ParameterScope& in_scope, const std::string& in_rawKeysAndValues,
            std::vector<::aidl::android::hardware::audio::core::VendorParameter>*
                    out_syncParameters,
            std::vector<::aidl::android::hardware::audio::core::VendorParameter>*
                    out_asyncParameters) override;

    ::ndk::ScopedAStatus parseBluetoothA2dpReconfigureOffload(
            const std::string& in_rawValue,
            std::vector<::aidl::android::hardware::audio::core::VendorParameter>* _aidl_return)
            override;

    ::ndk::ScopedAStatus parseBluetoothLeReconfigureOffload(
            const std::string& in_rawValue,
            std::vector<::aidl::android::hardware::audio::core::VendorParameter>* _aidl_return)
            override;

    ::ndk::ScopedAStatus processVendorParameters(
            const ParameterScope& in_scope,
            const std::vector<::aidl::android::hardware::audio::core::VendorParameter>&
                    in_parameters,
            std::string* _aidl_return) override;

  private:
    template<typename F>
    ::ndk::ScopedAStatus callWithRetryOnCrash(F method);

    std::shared_ptr<::aidl::android::media::audio::IHalAdapterVendorExtension> getService(
            bool reset = false);
    std::shared_ptr<::aidl::android::media::audio::IHalAdapterVendorExtension>
    getFallbackService_l() REQUIRES(mLock);

    std::mutex mLock;
    std::optional<std::shared_ptr<::aidl::android::media::audio::IHalAdapterVendorExtension>>
            mVendorExt GUARDED_BY(mLock);
    std::shared_ptr<::aidl::android::media::audio::IHalAdapterVendorExtension> mFallbackVendorExt
            GUARDED_BY(mLock);
};

}  // namespace android
