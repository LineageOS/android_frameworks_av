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

#include <camera/CameraUtils.h>
#include <com_android_internal_camera_flags.h>

#include "../CameraService.h"

#include <android/hardware/camera2/ICameraInjectionToken.h>

#include <gtest/gtest.h>

#include <memory>
#include <vector>

using namespace android;
using namespace android::hardware::camera;
using android::hardware::camera2::CameraMetadataInfo;
using android::hardware::camera2::ICameraDeviceUser;

namespace flags = com::android::internal::camera::flags;

// Empty injection token.
class TestCameraInjectionToken : public hardware::camera2::BnCameraInjectionToken {
public:
    virtual ~TestCameraInjectionToken() {}
};

class InjectSessionParamsTest : public ::testing::Test {
protected:
    static sp<CameraService> sCameraService;
    static uid_t sOldUid;

    static void SetUpTestSuite() {
        sOldUid = getuid();
        setuid(AID_CAMERASERVER);
        sCameraService = new CameraService();
        sCameraService->clearCachedVariables();
    }

    static void TearDownTestSuite() {
        sCameraService = nullptr;
        setuid(sOldUid);
    }

    virtual void SetUp() override {
        if (!flags::cache_injected_session_params()) {
            GTEST_SKIP() << "cache_injected_session_params flag is disabled";
        }
    }
};

sp<CameraService> InjectSessionParamsTest::sCameraService = nullptr;
uid_t InjectSessionParamsTest::sOldUid = 0;

// Test that injected session parameters are cached in cameraserver and can be cleared.
TEST_F(InjectSessionParamsTest, TestInjectAndClearSessionParams) {
    sCameraService->clearInjectionState();
    const std::string cameraId = "0";
    const std::string packageName = "com.android.cameraserver.test";
    const int userId = 0;
    sp<TestCameraInjectionToken> token = new TestCameraInjectionToken();

    // Inject session parameters.
    CameraMetadata sessionParams;
    uint8_t aeMode = ANDROID_CONTROL_AE_MODE_ON_AUTO_FLASH;
    sessionParams.update(ANDROID_CONTROL_AE_MODE, &aeMode, 1);
    auto status = sCameraService->injectSessionParamsN(packageName, userId,
            cameraId, sessionParams, token);
    ASSERT_TRUE(status.isOk());

    // Verify that the session parameters are cached.
    CameraMetadata cachedParams;
    bool found = sCameraService->getInjectedSessionParams(userId, cameraId,
            packageName, &cachedParams);
    ASSERT_TRUE(found);

    // Verify that the session parameters injected are present in
    // the cached params.
    uint8_t aeModeCached;
    ASSERT_TRUE(cachedParams.exists(ANDROID_CONTROL_AE_MODE));
    camera_metadata_entry returnedEntry =
        cachedParams.find(ANDROID_CONTROL_AE_MODE);
    ASSERT_EQ(returnedEntry.count, 1u);
    ASSERT_EQ(returnedEntry.data.u8[0], aeMode);

    // Clear the session parameters.
    status = sCameraService->injectSessionParamsN(packageName, userId, cameraId, CameraMetadata(),
            token);
    ASSERT_TRUE(status.isOk());

    // Verify that the session parameters are cleared.
    found = sCameraService->getInjectedSessionParams(userId, cameraId, packageName, &cachedParams);
    ASSERT_FALSE(found);
}

// Test that session parameters are not found for a wrong package name.
TEST_F(InjectSessionParamsTest, TestInjectSessionParams_WrongPackageName) {
    sCameraService->clearInjectionState();

    const std::string cameraId = "0";
    const std::string packageName = "com.android.cameraserver.test";
    const std::string wrongPackageName = "com.android.cameraserver.test.wrong";
    const int userId = 0;
    sp<TestCameraInjectionToken> token = new TestCameraInjectionToken();

    // Inject session parameters.
    CameraMetadata sessionParams;
    uint8_t aeMode = ANDROID_CONTROL_AE_MODE_ON_AUTO_FLASH;
    sessionParams.update(ANDROID_CONTROL_AE_MODE, &aeMode, 1);
    auto status = sCameraService->injectSessionParamsN(packageName, userId,
            cameraId, sessionParams, token);
    ASSERT_TRUE(status.isOk());

    // Verify that the session parameters are not found for a wrong package name.
    CameraMetadata cachedParams;
    bool found = sCameraService->getInjectedSessionParams(userId, cameraId,
            wrongPackageName, &cachedParams);
    ASSERT_FALSE(found);

    // cleanup
    status = sCameraService->injectSessionParamsN(packageName, userId, cameraId, CameraMetadata(),
            token);
    ASSERT_TRUE(status.isOk());
}

// Test that injecting session parameters with a different token fails.
TEST_F(InjectSessionParamsTest, TestInjectSessionParams_DifferentToken) {
    sCameraService->clearInjectionState();

    const std::string cameraId = "0";
    const std::string packageName = "com.android.cameraserver.test";
    const int userId = 0;
    sp<TestCameraInjectionToken> token1 = new TestCameraInjectionToken();
    sp<TestCameraInjectionToken> token2 = new TestCameraInjectionToken();

    // Inject session parameters with the first token.
    CameraMetadata sessionParams1;
    uint8_t aeMode1 = ANDROID_CONTROL_AE_MODE_ON_AUTO_FLASH;
    sessionParams1.update(ANDROID_CONTROL_AE_MODE, &aeMode1, 1);
    auto status = sCameraService->injectSessionParamsN(packageName, userId,
            cameraId, sessionParams1, token1);

    // Attempt to inject new session parameters with the second token.
    CameraMetadata sessionParams2;
    uint8_t aeMode2 = ANDROID_CONTROL_AE_MODE_OFF;
    sessionParams2.update(ANDROID_CONTROL_AE_MODE, &aeMode2, 1);
    status = sCameraService->injectSessionParamsN(packageName, userId,
            cameraId, sessionParams2, token2);
    ASSERT_FALSE(status.isOk());

    // cleanup
    status = sCameraService->injectSessionParamsN(packageName, userId,
            cameraId, CameraMetadata(), token1);
    ASSERT_TRUE(status.isOk());
}

TEST_F(InjectSessionParamsTest, TestBinderDeathClearsCache) {
    sCameraService->clearInjectionState();

    const std::string cameraId = "0";
    const std::string packageName = "com.android.cameraserver.test";
    const int userId = 0;
    sp<TestCameraInjectionToken> token = new TestCameraInjectionToken();

    // Inject session parameters.
    CameraMetadata sessionParams;
    uint8_t aeMode = ANDROID_CONTROL_AE_MODE_ON_AUTO_FLASH;
    sessionParams.update(ANDROID_CONTROL_AE_MODE, &aeMode, 1);
    auto status = sCameraService->injectSessionParamsN(packageName, userId,
            cameraId, sessionParams, token);
    ASSERT_TRUE(status.isOk());

    // Verify they are cached.
    CameraMetadata cachedParams;
    ASSERT_TRUE(sCameraService->getInjectedSessionParams(userId, cameraId,
            packageName, &cachedParams));

    // Simulate binder death.
    sCameraService->simulateBinderDeathForTest(IInterface::asBinder(token));

    // Verify they are cleared.
    ASSERT_FALSE(sCameraService->getInjectedSessionParams(userId, cameraId,
            packageName, &cachedParams));
}
