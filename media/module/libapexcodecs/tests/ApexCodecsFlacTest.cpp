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

#include <C2.h>
#include <C2Component.h>
#include <android-base/properties.h>
#include <android/api-level.h>
#include <android_media_swcodec_flags.h>
#include <apex/ApexCodecs.h>
#include <apex/ApexCodecsParam.h>
#include <gtest/gtest.h>

#include <memory>
#include <vector>

static int GetApiLevel() {
    int apiLevel = android_get_device_api_level();
    bool isPreview = (android::base::GetIntProperty("ro.build.version.preview_sdk", 0) != 0);
    return isPreview ? apiLevel + 1 : apiLevel;
}

TEST(ApexCodecsFlacTest, ProcessFlacDecoderTest) {
    ApexCodec_ComponentStore* store = ApexCodec_GetComponentStore();
    ASSERT_NE(store, nullptr);

    ApexCodec_Component* component = nullptr;
    ApexCodec_Status status =
            ApexCodec_Component_create(store, "c2.android.inproc.flac.decoder", &component);
    if (status == APEXCODEC_STATUS_NOT_FOUND) {
        if (GetApiLevel() >= 37 && android::media::swcodec::flags::flac_inproc_software_decoder()) {
            FAIL() << "c2.android.inproc.flac.decoder was not registered, but the flag is enabled!";
        } else {
            GTEST_SKIP() << "c2.android.inproc.flac.decoder is not registered / flag disabled";
        }
    }
    ASSERT_EQ(status, APEXCODEC_STATUS_OK);
    ASSERT_NE(component, nullptr);

    ASSERT_EQ(ApexCodec_Component_start(component), APEXCODEC_STATUS_OK);

    // 1. Feed FLAC STREAMINFO header
    uint8_t flacHeader[] = {0x66, 0x4c, 0x61, 0x43, 0x80, 0x00, 0x00, 0x22, 0x04, 0x80, 0x04,
                            0x80, 0x00, 0x05, 0x6a, 0x00, 0x09, 0xa4, 0x0b, 0xb8, 0x02, 0xf0,
                            0x00, 0x07, 0x47, 0x00, 0x70, 0xa2, 0x5b, 0x71, 0x6f, 0xcf, 0x17,
                            0x04, 0x13, 0xdb, 0x55, 0x90, 0x00, 0xd7, 0x96, 0xe1};

    ApexCodec_Buffer* inputBuffer = ApexCodec_Buffer_create();
    ASSERT_NE(inputBuffer, nullptr);
    ApexCodec_LinearBuffer inLinear;
    inLinear.data = flacHeader;
    inLinear.size = sizeof(flacHeader);
    ASSERT_EQ(ApexCodec_Buffer_setLinearBuffer(inputBuffer, &inLinear), APEXCODEC_STATUS_OK);
    ApexCodec_Buffer_setBufferInfo(inputBuffer, APEXCODEC_FLAG_CODEC_CONFIG, 0, 0);

    ApexCodec_Buffer* outputBuffer = ApexCodec_Buffer_create();
    ASSERT_NE(outputBuffer, nullptr);

    size_t outSize = 65536;
    std::unique_ptr<uint8_t[]> outData(new uint8_t[outSize]);
    ApexCodec_LinearBuffer outLinear;
    outLinear.data = outData.get();
    outLinear.size = outSize;
    ASSERT_EQ(ApexCodec_Buffer_setLinearBuffer(outputBuffer, &outLinear), APEXCODEC_STATUS_OK);

    size_t consumed = 0;
    size_t produced = 0;

    // Process CSD config block
    ASSERT_EQ(
            ApexCodec_Component_process(component, inputBuffer, outputBuffer, &consumed, &produced),
            APEXCODEC_STATUS_OK);
    ASSERT_EQ(consumed, sizeof(flacHeader));

    // Cleanup
    ApexCodec_Buffer_destroy(inputBuffer);
    ApexCodec_Buffer_destroy(outputBuffer);
    ApexCodec_Component_destroy(component);
}

TEST(ApexCodecsFlacTest, ProcessFlacDecoderErrorTest) {
    ApexCodec_ComponentStore* store = ApexCodec_GetComponentStore();
    ASSERT_NE(store, nullptr);

    ApexCodec_Component* component = nullptr;
    ApexCodec_Status status =
            ApexCodec_Component_create(store, "c2.android.inproc.flac.decoder", &component);
    if (status == APEXCODEC_STATUS_NOT_FOUND) {
        GTEST_SKIP() << "c2.android.inproc.flac.decoder is not registered / flag disabled";
    }
    ASSERT_EQ(status, APEXCODEC_STATUS_OK);
    ASSERT_NE(component, nullptr);

    ASSERT_EQ(ApexCodec_Component_start(component), APEXCODEC_STATUS_OK);

    uint8_t badHeader[] = {0, 1, 2, 3, 4};
    ApexCodec_Buffer* inputBuffer = ApexCodec_Buffer_create();
    ApexCodec_LinearBuffer inLinear;
    inLinear.data = badHeader;
    inLinear.size = sizeof(badHeader);
    ApexCodec_Buffer_setLinearBuffer(inputBuffer, &inLinear);
    ApexCodec_Buffer_setBufferInfo(inputBuffer, APEXCODEC_FLAG_CODEC_CONFIG, 0, 0);

    ApexCodec_Buffer* outputBuffer = ApexCodec_Buffer_create();
    size_t outSize = 65536;
    std::unique_ptr<uint8_t[]> outData(new uint8_t[outSize]);
    ApexCodec_LinearBuffer outLinear;
    outLinear.data = outData.get();
    outLinear.size = outSize;
    ApexCodec_Buffer_setLinearBuffer(outputBuffer, &outLinear);

    size_t consumed = 0;
    size_t produced = 0;
    ASSERT_EQ(
            ApexCodec_Component_process(component, inputBuffer, outputBuffer, &consumed, &produced),
            APEXCODEC_STATUS_CORRUPTED);

    ApexCodec_Component_destroy(component);
    ASSERT_EQ(ApexCodec_Component_create(store, "c2.android.inproc.flac.decoder", &component),
              APEXCODEC_STATUS_OK);
    ASSERT_EQ(ApexCodec_Component_start(component), APEXCODEC_STATUS_OK);

    ApexCodec_Buffer_clear(inputBuffer);
    ApexCodec_Buffer_setBufferInfo(inputBuffer, APEXCODEC_FLAG_END_OF_STREAM, 0, 0);
    ASSERT_EQ(
            ApexCodec_Component_process(component, inputBuffer, outputBuffer, &consumed, &produced),
            APEXCODEC_STATUS_OK);
    ASSERT_EQ(consumed, 0);
    ASSERT_EQ(produced, 0);
    ApexCodec_BufferFlags outFlags;
    uint64_t outFrameIndex, outTimestamp;
    ASSERT_EQ(
            ApexCodec_Buffer_getBufferInfo(outputBuffer, &outFlags, &outFrameIndex, &outTimestamp),
            APEXCODEC_STATUS_OK);
    EXPECT_TRUE((outFlags & APEXCODEC_FLAG_END_OF_STREAM) != 0);

    ApexCodec_Buffer_destroy(inputBuffer);
    ApexCodec_Buffer_destroy(outputBuffer);
    ApexCodec_Component_destroy(component);
}

TEST(ApexCodecsFlacTest, ProcessFlacDecoderCsdResubmissionTest) {
    ApexCodec_ComponentStore* store = ApexCodec_GetComponentStore();
    ASSERT_NE(store, nullptr);

    ApexCodec_Component* component = nullptr;
    ApexCodec_Status status =
            ApexCodec_Component_create(store, "c2.android.inproc.flac.decoder", &component);
    if (status == APEXCODEC_STATUS_NOT_FOUND) {
        GTEST_SKIP() << "c2.android.inproc.flac.decoder is not registered / flag disabled";
    }
    ASSERT_EQ(status, APEXCODEC_STATUS_OK);

    ASSERT_EQ(ApexCodec_Component_start(component), APEXCODEC_STATUS_OK);

    uint8_t flacHeader[] = {0x66, 0x4c, 0x61, 0x43, 0x80, 0x00, 0x00, 0x22, 0x04, 0x80, 0x04,
                            0x80, 0x00, 0x05, 0x6a, 0x00, 0x09, 0xa4, 0x0b, 0xb8, 0x02, 0xf0,
                            0x00, 0x07, 0x47, 0x00, 0x70, 0xa2, 0x5b, 0x71, 0x6f, 0xcf, 0x17,
                            0x04, 0x13, 0xdb, 0x55, 0x90, 0x00, 0xd7, 0x96, 0xe1};

    ApexCodec_Buffer* inputBuffer = ApexCodec_Buffer_create();
    ApexCodec_LinearBuffer inLinear;
    inLinear.data = flacHeader;
    inLinear.size = sizeof(flacHeader);
    ApexCodec_Buffer_setLinearBuffer(inputBuffer, &inLinear);
    ApexCodec_Buffer_setBufferInfo(inputBuffer, APEXCODEC_FLAG_CODEC_CONFIG, 0, 0);

    ApexCodec_Buffer* outputBuffer = ApexCodec_Buffer_create();
    size_t outSize = 65536;
    std::unique_ptr<uint8_t[]> outData(new uint8_t[outSize]);
    ApexCodec_LinearBuffer outLinear;
    outLinear.data = outData.get();
    outLinear.size = outSize;
    ApexCodec_Buffer_setLinearBuffer(outputBuffer, &outLinear);

    size_t consumed = 0;
    size_t produced = 0;

    ASSERT_EQ(
            ApexCodec_Component_process(component, inputBuffer, outputBuffer, &consumed, &produced),
            APEXCODEC_STATUS_OK);
    ASSERT_EQ(consumed, sizeof(flacHeader));

    consumed = 0;
    produced = 0;
    ASSERT_EQ(
            ApexCodec_Component_process(component, inputBuffer, outputBuffer, &consumed, &produced),
            APEXCODEC_STATUS_OK);
    ASSERT_EQ(consumed, sizeof(flacHeader));
    ASSERT_EQ(produced, 0);

    ApexCodec_Buffer_destroy(inputBuffer);
    ApexCodec_Buffer_destroy(outputBuffer);
    ApexCodec_Component_destroy(component);
}

TEST(ApexCodecsFlacTest, ProcessFlacDecoderOutputTooSmallTest) {
    ApexCodec_ComponentStore* store = ApexCodec_GetComponentStore();
    ASSERT_NE(store, nullptr);

    ApexCodec_Component* component = nullptr;
    ApexCodec_Status status =
            ApexCodec_Component_create(store, "c2.android.inproc.flac.decoder", &component);
    if (status == APEXCODEC_STATUS_NOT_FOUND) {
        GTEST_SKIP() << "c2.android.inproc.flac.decoder is not registered / flag disabled";
    }
    ASSERT_EQ(status, APEXCODEC_STATUS_OK);

    ASSERT_EQ(ApexCodec_Component_start(component), APEXCODEC_STATUS_OK);

    uint8_t flacHeader[] = {0x66, 0x4c, 0x61, 0x43, 0x80, 0x00, 0x00, 0x22, 0x04, 0x80, 0x04,
                            0x80, 0x00, 0x05, 0x6a, 0x00, 0x09, 0xa4, 0x0b, 0xb8, 0x02, 0xf0,
                            0x00, 0x07, 0x47, 0x00, 0x70, 0xa2, 0x5b, 0x71, 0x6f, 0xcf, 0x17,
                            0x04, 0x13, 0xdb, 0x55, 0x90, 0x00, 0xd7, 0x96, 0xe1};

    ApexCodec_Buffer* inputBuffer = ApexCodec_Buffer_create();
    ApexCodec_LinearBuffer inLinear;
    inLinear.data = flacHeader;
    inLinear.size = sizeof(flacHeader);
    ApexCodec_Buffer_setLinearBuffer(inputBuffer, &inLinear);
    ApexCodec_Buffer_setBufferInfo(inputBuffer, APEXCODEC_FLAG_CODEC_CONFIG, 0, 0);

    ApexCodec_Buffer* outputBuffer = ApexCodec_Buffer_create();

    size_t consumed = 0;
    size_t produced = 0;

    ASSERT_EQ(
            ApexCodec_Component_process(component, inputBuffer, outputBuffer, &consumed, &produced),
            APEXCODEC_STATUS_OK);

    uint8_t dummyFrame[] = {0, 1, 2, 3, 4};
    inLinear.data = dummyFrame;
    inLinear.size = sizeof(dummyFrame);
    ApexCodec_Buffer_setLinearBuffer(inputBuffer, &inLinear);
    ApexCodec_Buffer_setBufferInfo(inputBuffer, ApexCodec_BufferFlags(0), 1, 1000);

    ASSERT_EQ(
            ApexCodec_Component_process(component, inputBuffer, outputBuffer, &consumed, &produced),
            APEXCODEC_STATUS_NO_MEMORY);

    ApexCodec_LinearBuffer configUpdates;
    bool ownedByClient;
    ASSERT_EQ(ApexCodec_Buffer_getConfigUpdates(outputBuffer, &configUpdates, &ownedByClient),
              APEXCODEC_STATUS_OK);
    EXPECT_GT(configUpdates.size, 0);
    EXPECT_FALSE(ownedByClient);

    ApexCodec_Buffer_destroy(inputBuffer);
    ApexCodec_Buffer_destroy(outputBuffer);
    ApexCodec_Component_destroy(component);
}
