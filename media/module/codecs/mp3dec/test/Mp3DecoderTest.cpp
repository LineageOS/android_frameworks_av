/*
 * Copyright (C) 2019 The Android Open Source Project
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
#define LOG_TAG "Mp3DecoderTest"

#include <utils/Log.h>

#include <audio_utils/sndfile.h>
#include <memory>
#include <stdio.h>
#include <string>
#include <tuple>
#include <vector>

#include "mp3reader.h"
#include "Mp3Decoder.h"
#include "Mp3DecoderSymphonia.h"

#include "gtest/gtest.h"
#include "Mp3DecoderTestEnvironment.h"

#define OUTPUT_FILE "/data/local/tmp/mp3Decode.out"

constexpr int32_t kInputBufferSize = 1024 * 10;
constexpr int32_t kOutputBufferSize = 4608 * 2;
constexpr int32_t kMaxCount = 10;
constexpr int32_t kNumFrameReset = 150;

using namespace std;

static Mp3DecoderTestEnvironment *gEnv = nullptr;

class Mp3DecoderTestBase {
  public:
    virtual ~Mp3DecoderTestBase() = default;
    virtual int32_t decode(const uint8_t* inputPtr, size_t inputLen, uint8_t* outPtr,
            size_t* outLenBytes) = 0;
    virtual void getParams(uint32_t* sampleRate, uint32_t* channels) = 0;
    virtual void reset() = 0;
};

class Mp3DecoderTest : public Mp3DecoderTestBase {
    std::unique_ptr<Mp3Decoder> mImpl;
  public:
    Mp3DecoderTest(std::unique_ptr<Mp3Decoder> impl) : mImpl(std::move(impl)) {}
    int32_t decode(const uint8_t* inputPtr, size_t inputLen, uint8_t* outPtr,
            size_t* outLenBytes) override {
        return mImpl->decode(inputPtr, inputLen, outPtr, outLenBytes);
    }
    void getParams(uint32_t* sampleRate, uint32_t* channels) override {
        mImpl->getParams(sampleRate, channels);
    }
    void reset() override {
        mImpl->reset();
    }
};

class Mp3DecoderTestSymphonia : public Mp3DecoderTestBase {
    std::unique_ptr<Mp3DecoderSymphonia> mImpl;
  public:
    Mp3DecoderTestSymphonia(std::unique_ptr<Mp3DecoderSymphonia> impl) : mImpl(std::move(impl)) {}
    int32_t decode(const uint8_t* inputPtr, size_t inputLen, uint8_t* outPtr,
            size_t* outLenBytes) override {
        return mImpl->decode(inputPtr, inputLen, outPtr, outLenBytes);
    }
    void getParams(uint32_t* sampleRate, uint32_t* channels) override {
        mImpl->getParams(sampleRate, channels);
    }
    void reset() override {
        mImpl->reset();
    }
};

class Mp3DecoderTestRunner : public ::testing::TestWithParam<tuple<string>> {
  public:
    Mp3DecoderTestRunner() = default;
};

int32_t DecodeFrames(Mp3DecoderTestBase* decoder, Mp3Reader& mp3Reader, SNDFILE *outFileHandle,
                     SF_INFO sfInfo, int32_t frameCount = INT32_MAX) {
    uint8_t inputBuf[kInputBufferSize];
    int16_t outputBuf[kOutputBufferSize];
    uint32_t bytesRead;
    int32_t decoderErr = 0;
    while (frameCount > 0) {
        bool success = mp3Reader.getFrame(inputBuf, &bytesRead);
        if (!success) {
            break;
        }
        size_t outLenBytes = kOutputBufferSize * sizeof(int16_t);
        decoderErr = decoder->decode(inputBuf, bytesRead,
                reinterpret_cast<uint8_t*>(outputBuf), &outLenBytes);
        if (decoderErr != 0) break;
        sf_writef_short(outFileHandle, outputBuf,
                (outLenBytes / sizeof(int16_t)) / sfInfo.channels);
        frameCount--;
    }
    return decoderErr;
}

SNDFILE *openOutputFile(Mp3Reader& mp3Reader, SF_INFO *sfInfo) {
    memset(sfInfo, 0, sizeof(SF_INFO));
    sfInfo->channels = mp3Reader.getNumChannels();
    sfInfo->format = SF_FORMAT_WAV | SF_FORMAT_PCM_16;
    sfInfo->samplerate = mp3Reader.getSampleRate();
    SNDFILE *outFileHandle = sf_open(OUTPUT_FILE, SFM_WRITE, sfInfo);
    return outFileHandle;
}

TEST_P(Mp3DecoderTestRunner, MultiCreateMp3DecoderTest) {
    for (int count = 0; count < kMaxCount; count++) {
        {
            auto decoder = Mp3DecoderSymphonia::Create();
            ASSERT_NE(decoder, nullptr) << "Failed to create Mp3DecoderSymphonia";
        }
        {
            auto decoder = Mp3Decoder::Create();
            ASSERT_NE(decoder, nullptr) << "Failed to create Mp3Decoder";
        }
    }
}

TEST_P(Mp3DecoderTestRunner, DecodeTest) {
    tuple<string> params = GetParam();
    string inputFile = gEnv->getRes() + get<0>(params);

    for (bool useRust : {false, true}) {
        Mp3Reader mp3Reader;
        bool status = mp3Reader.init(inputFile.c_str());
        ASSERT_TRUE(status) << "Unable to initialize the mp3Reader";

        std::unique_ptr<Mp3DecoderTestBase> decoder;
        if (useRust) {
            auto impl = Mp3DecoderSymphonia::Create();
            ASSERT_NE(impl, nullptr);
            decoder = std::make_unique<Mp3DecoderTestSymphonia>(std::move(impl));
        } else {
            auto impl = Mp3Decoder::Create();
            ASSERT_NE(impl, nullptr);
            decoder = std::make_unique<Mp3DecoderTest>(std::move(impl));
        }

        // Open the output file.
        SF_INFO sfInfo;
        SNDFILE *outFileHandle = openOutputFile(mp3Reader, &sfInfo);
        ASSERT_NE(outFileHandle, nullptr) << "Error opening output file for writing decoded output";

        int32_t decoderErr = DecodeFrames(decoder.get(), mp3Reader, outFileHandle, sfInfo);
        ASSERT_EQ(decoderErr, 0) << "Failed to decode the frames";

        uint32_t sampleRate, channels;
        decoder->getParams(&sampleRate, &channels);
        ASSERT_EQ(sfInfo.channels, channels) << "Number of channels does not match";
        ASSERT_EQ(sfInfo.samplerate, sampleRate) << "Sample rate does not match";

        mp3Reader.close();
        sf_close(outFileHandle);
    }
}

TEST_P(Mp3DecoderTestRunner, ResetDecoderTest) {
    tuple<string> params = GetParam();
    string inputFile = gEnv->getRes() + get<0>(params);

    for (bool useRust : {false, true}) {
        Mp3Reader mp3Reader;
        bool status = mp3Reader.init(inputFile.c_str());
        ASSERT_TRUE(status) << "Unable to initialize the mp3Reader";

        std::unique_ptr<Mp3DecoderTestBase> decoder;
        if (useRust) {
            auto impl = Mp3DecoderSymphonia::Create();
            ASSERT_NE(impl, nullptr);
            decoder = std::make_unique<Mp3DecoderTestSymphonia>(std::move(impl));
        } else {
            auto impl = Mp3Decoder::Create();
            ASSERT_NE(impl, nullptr);
            decoder = std::make_unique<Mp3DecoderTest>(std::move(impl));
        }

        // Open the output file.
        SF_INFO sfInfo;
        SNDFILE *outFileHandle = openOutputFile(mp3Reader, &sfInfo);
        ASSERT_NE(outFileHandle, nullptr) << "Error opening output file for writing decoded output";

        int32_t decoderErr;
        decoderErr = DecodeFrames(decoder.get(), mp3Reader, outFileHandle, sfInfo, kNumFrameReset);
        ASSERT_EQ(decoderErr, 0) << "Failed to decode the frames";

        uint32_t sampleRate, channels;
        decoder->getParams(&sampleRate, &channels);
        ASSERT_EQ(sfInfo.channels, channels) << "Number of channels does not match";
        ASSERT_EQ(sfInfo.samplerate, sampleRate) << "Sample rate does not match";

        decoder->reset();
        // Decode the same file.
        decoderErr = DecodeFrames(decoder.get(), mp3Reader, outFileHandle, sfInfo);
        ASSERT_EQ(decoderErr, 0) << "Failed to decode the frames";

        decoder->getParams(&sampleRate, &channels);
        ASSERT_EQ(sfInfo.channels, channels) << "Number of channels does not match";
        ASSERT_EQ(sfInfo.samplerate, sampleRate) << "Sample rate does not match";

        mp3Reader.close();
        sf_close(outFileHandle);
    }
}

INSTANTIATE_TEST_SUITE_P(Mp3DecoderTestAll, Mp3DecoderTestRunner,
                         ::testing::Values(
                             make_tuple("bbb_44100hz_2ch_128kbps_mp3_30sec.mp3"),
                             make_tuple("bbb_44100hz_2ch_128kbps_mp3_5mins.mp3"),
                             make_tuple("bug_136053885.mp3"),
                             make_tuple("bbb_2ch_44kHz_lame_crc.mp3"),
                             make_tuple("bbb_mp3_stereo_192kbps_48000hz.mp3")
                         ));

TEST(Mp3DecoderSymphoniaTest, ParseHeaderTest) {
    uint32_t validHeader = 0xFFFB9064;
    Mp3HeaderInfo info;
    int32_t status = Mp3DecoderSymphonia::parseHeader(validHeader, &info);
    EXPECT_EQ(status, 0);
    EXPECT_EQ(info.sample_rate, 44100);
    EXPECT_EQ(info.channels, 2);
    EXPECT_EQ(info.bitrate, 128);

    uint32_t invalidHeader = 0x00000000;
    status = Mp3DecoderSymphonia::parseHeader(invalidHeader, &info);
    EXPECT_NE(status, 0);
}

TEST(Mp3DecoderTest, DecodeInvalidDataTest) {
    for (bool useRust : {false, true}) {
        std::unique_ptr<Mp3DecoderTestBase> decoder;
        if (useRust) {
            auto impl = Mp3DecoderSymphonia::Create();
            ASSERT_NE(impl, nullptr);
            decoder = std::make_unique<Mp3DecoderTestSymphonia>(std::move(impl));
        } else {
            auto impl = Mp3Decoder::Create();
            ASSERT_NE(impl, nullptr);
            decoder = std::make_unique<Mp3DecoderTest>(std::move(impl));
        }

        uint8_t badData[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
        uint8_t outBuf[kOutputBufferSize];
        size_t outLen = sizeof(outBuf);
        int32_t status = decoder->decode(badData, sizeof(badData), outBuf, &outLen);
        if (useRust) {
            EXPECT_NE(status, 0);
        } else {
            if (status == 0) {
                for (size_t i = 0; i < outLen; ++i) {
                    ASSERT_EQ(outBuf[i], 0);
                }
            }
        }
    }
}

int main(int argc, char **argv) {
    gEnv = new Mp3DecoderTestEnvironment();
    ::testing::AddGlobalTestEnvironment(gEnv);
    ::testing::InitGoogleTest(&argc, argv);
    int status = gEnv->initFromOptions(argc, argv);
    if (status == 0) {
        status = RUN_ALL_TESTS();
        ALOGV("Test result = %d\n", status);
    }
    return status;
}
