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

#include <gtest/gtest.h>

#include <HalAdapterVendorExtensionWrapper.h>
#include <aidl/android/hardware/audio/core/VendorParameter.h>
#include <media/AudioParameter.h>

namespace android {

using ::aidl::android::hardware::audio::core::VendorParameter;
using ::aidl::android::media::audio::IHalAdapterVendorExtension;
using ParameterScope = ::aidl::android::media::audio::IHalAdapterVendorExtension::ParameterScope;
using ScopeType = ::aidl::android::media::audio::IHalAdapterVendorExtension::ScopeType;

class HalAdapterVendorExtensionWrapperTest : public ::testing::Test {
  protected:
    void SetUp() override {
        mWrapper = ndk::SharedRefBase::make<HalAdapterVendorExtensionWrapper>();
    }

    std::shared_ptr<HalAdapterVendorExtensionWrapper> mWrapper;
};

TEST_F(HalAdapterVendorExtensionWrapperTest, ParseVendorParameterIds_NullReturn) {
    ParameterScope scope;
    scope.scope = ScopeType::MODULE;
    auto status = mWrapper->parseVendorParameterIds(scope, AudioParameter::keyClipTransitionSupport,
                                                    nullptr);
    EXPECT_EQ(EX_ILLEGAL_ARGUMENT, status.getExceptionCode());
}

TEST_F(HalAdapterVendorExtensionWrapperTest, ParseVendorParameterIds_Valid) {
    ParameterScope scope;
    scope.scope = ScopeType::MODULE;
    std::vector<std::string> parsedIds = {"stale_id"};
    EXPECT_TRUE(mWrapper->parseVendorParameterIds(scope, AudioParameter::keyClipTransitionSupport,
                                                  &parsedIds)
                        .isOk());
    ASSERT_EQ(1UL, parsedIds.size());
    EXPECT_EQ(AudioParameter::keyClipTransitionSupport, parsedIds[0]);
}

TEST_F(HalAdapterVendorExtensionWrapperTest, ParseVendorParameters_NullOutSyncParameters) {
    ParameterScope scope;
    scope.scope = ScopeType::MODULE;
    std::vector<VendorParameter> asyncParams;
    auto status = mWrapper->parseVendorParameters(scope, "dummy_key=val", nullptr, &asyncParams);
    EXPECT_EQ(EX_ILLEGAL_ARGUMENT, status.getExceptionCode());
}

TEST_F(HalAdapterVendorExtensionWrapperTest, ParseVendorParameters_NullOutAsyncParameters) {
    ParameterScope scope;
    scope.scope = ScopeType::MODULE;
    std::vector<VendorParameter> syncParams;
    auto status = mWrapper->parseVendorParameters(scope, "dummy_key=val", &syncParams, nullptr);
    EXPECT_EQ(EX_ILLEGAL_ARGUMENT, status.getExceptionCode());
}

TEST_F(HalAdapterVendorExtensionWrapperTest, ParseVendorParameters_Valid) {
    ParameterScope scope;
    scope.scope = ScopeType::MODULE;
    VendorParameter staleParam;
    staleParam.id = "stale_param";
    std::vector<VendorParameter> syncParams = {staleParam};
    std::vector<VendorParameter> asyncParams = {staleParam};
    EXPECT_TRUE(mWrapper->parseVendorParameters(scope, "dummy_key=val", &syncParams, &asyncParams)
                        .isOk());
    EXPECT_TRUE(syncParams.empty());
    EXPECT_TRUE(asyncParams.empty());
}

TEST_F(HalAdapterVendorExtensionWrapperTest, ParseBluetoothA2dpReconfigureOffload_NullReturn) {
    auto status = mWrapper->parseBluetoothA2dpReconfigureOffload("dummy_value", nullptr);
    EXPECT_EQ(EX_ILLEGAL_ARGUMENT, status.getExceptionCode());
}

TEST_F(HalAdapterVendorExtensionWrapperTest, ParseBluetoothA2dpReconfigureOffload_Valid) {
    VendorParameter staleParam;
    staleParam.id = "stale_param";
    std::vector<VendorParameter> params = {staleParam};
    EXPECT_TRUE(mWrapper->parseBluetoothA2dpReconfigureOffload("dummy_value", &params).isOk());
    EXPECT_TRUE(params.empty());
}

TEST_F(HalAdapterVendorExtensionWrapperTest, ParseBluetoothLeReconfigureOffload_NullReturn) {
    auto status = mWrapper->parseBluetoothLeReconfigureOffload("dummy_value", nullptr);
    EXPECT_EQ(EX_ILLEGAL_ARGUMENT, status.getExceptionCode());
}

TEST_F(HalAdapterVendorExtensionWrapperTest, ParseBluetoothLeReconfigureOffload_Valid) {
    VendorParameter staleParam;
    staleParam.id = "stale_param";
    std::vector<VendorParameter> params = {staleParam};
    EXPECT_TRUE(mWrapper->parseBluetoothLeReconfigureOffload("dummy_value", &params).isOk());
    EXPECT_TRUE(params.empty());
}

TEST_F(HalAdapterVendorExtensionWrapperTest, ProcessVendorParameters_NullReturn) {
    ParameterScope scope;
    scope.scope = ScopeType::MODULE;
    std::vector<VendorParameter> params;
    auto status = mWrapper->processVendorParameters(scope, params, nullptr);
    EXPECT_EQ(EX_ILLEGAL_ARGUMENT, status.getExceptionCode());
}

TEST_F(HalAdapterVendorExtensionWrapperTest, ProcessVendorParameters_Valid_ModuleScope) {
    ParameterScope scope;
    scope.scope = ScopeType::MODULE;
    VendorParameter param;
    param.id = AudioParameter::keyClipTransitionSupport;
    std::vector<VendorParameter> params = {param};
    std::string result = "stale_data";

    EXPECT_TRUE(mWrapper->processVendorParameters(scope, params, &result).isOk());
    EXPECT_FALSE(result.empty());

    AudioParameter parsedResult(String8(result.c_str()));
    int val = 0;
    EXPECT_EQ(NO_ERROR,
              parsedResult.getInt(String8(AudioParameter::keyClipTransitionSupport), val));
    EXPECT_EQ(1, val);
}

TEST_F(HalAdapterVendorExtensionWrapperTest, ProcessVendorParameters_Valid_NonModuleScope) {
    ParameterScope scope;
    scope.scope = ScopeType::STREAM;
    VendorParameter param;
    param.id = AudioParameter::keyClipTransitionSupport;
    std::vector<VendorParameter> params = {param};
    std::string result = "stale_data";

    EXPECT_TRUE(mWrapper->processVendorParameters(scope, params, &result).isOk());
    EXPECT_TRUE(result.empty());
}

}  // namespace android
