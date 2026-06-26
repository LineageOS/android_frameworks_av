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
#define LOG_TAG "FLACDecoderTest"
#include <utils/Log.h>

#include <fstream>
#include <memory>
#include <tuple>
#include <vector>

#include "FLACDecoder.h"
#include "FLACDecoderSymphonia.h"

#include "gtest/gtest.h"
#include "FlacDecoderTestEnvironment.h"

#define OUTPUT_FILE_NAME "/data/local/tmp/flacDecode.out"

constexpr int32_t kMaxCount = 10;
constexpr int32_t kMaxBlockSize = 4096;
constexpr int32_t CODEC_CONFIG_FLAG = 32;

struct FrameInfo {
    int32_t bytesCount;
    uint32_t flags;
    int64_t timestamp;
};

static FlacDecoderTestEnvironment *gEnv = nullptr;

namespace android {

struct TestStreamInfo {
    uint32_t sample_rate;
    uint32_t channels;
    uint64_t total_samples;
    uint32_t max_blocksize;
};

class FlacDecoderTestBase {
  public:
    virtual ~FlacDecoderTestBase() = default;
    virtual status_t parseMetadata(const uint8_t *inBuffer, size_t inBufferLen) = 0;
    virtual TestStreamInfo getStreamInfo() const = 0;
    virtual status_t decodeOneFrame(const uint8_t *inBuffer, size_t inBufferLen,
            void *outBuffer, size_t *outBufferLen, bool outputFloat = false) = 0;
    virtual void flush() = 0;
};

class FlacDecoderTest : public FlacDecoderTestBase {
    std::unique_ptr<FLACDecoder> mImpl;
  public:
    FlacDecoderTest(std::unique_ptr<FLACDecoder> impl) : mImpl(std::move(impl)) {}
    status_t parseMetadata(const uint8_t *inBuffer, size_t inBufferLen) override {
        return mImpl->parseMetadata(inBuffer, inBufferLen);
    }
    TestStreamInfo getStreamInfo() const override {
        auto info = mImpl->getStreamInfo();
        return { info.sample_rate, info.channels, info.total_samples, info.max_blocksize };
    }
    status_t decodeOneFrame(const uint8_t *inBuffer, size_t inBufferLen,
            void *outBuffer, size_t *outBufferLen, bool outputFloat) override {
        return mImpl->decodeOneFrame(inBuffer, inBufferLen, outBuffer, outBufferLen, outputFloat);
    }
    void flush() override {
        mImpl->flush();
    }
};

class FlacDecoderTestSymphonia : public FlacDecoderTestBase {
    std::unique_ptr<FLACDecoderSymphonia> mImpl;
  public:
    FlacDecoderTestSymphonia(std::unique_ptr<FLACDecoderSymphonia> impl) : mImpl(std::move(impl)) {}
    status_t parseMetadata(const uint8_t *inBuffer, size_t inBufferLen) override {
        return mImpl->parseMetadata(inBuffer, inBufferLen);
    }
    TestStreamInfo getStreamInfo() const override {
        auto info = mImpl->getStreamInfo();
        return { info.sample_rate, info.channels, info.total_samples, info.max_blocksize };
    }
    status_t decodeOneFrame(const uint8_t *inBuffer, size_t inBufferLen,
            void *outBuffer, size_t *outBufferLen, bool outputFloat) override {
        return mImpl->decodeOneFrame(inBuffer, inBufferLen, outBuffer, outBufferLen, outputFloat);
    }
    void flush() override {
        mImpl->flush();
    }
};

class FLACDecoderTestRunner : public ::testing::TestWithParam<tuple<string, string, bool>> {
  public:
    FLACDecoderTestRunner() = default;
};

void getInfo(string infoFileName, vector<FrameInfo> &Info) {
    ifstream eleInfo;
    eleInfo.open(infoFileName);
    ASSERT_EQ(eleInfo.is_open(), true);
    int32_t bytesCount = 0;
    uint32_t flags = 0;
    int64_t timestamp = 0;
    while (1) {
        if (!(eleInfo >> bytesCount)) break;
        eleInfo >> flags;
        eleInfo >> timestamp;
        Info.push_back({bytesCount, flags, timestamp});
    }
    if (eleInfo.is_open()) eleInfo.close();
}

int32_t processFlacDecoder(
        FlacDecoderTestBase* flacDecoder,
        ifstream& eleStream,
        const vector<FrameInfo>& Info,
        int32_t offset,
        int32_t range,
        bool outputFloat,
        ofstream &ostrm,
        bool* hasStreamInfo,
        int32_t* inputBufferCount,
        TestStreamInfo* streamInfo) {
    int32_t frameID = offset;
    if (range + offset > Info.size() || range < 0 || offset > Info.size() - 1 || offset < 0) {
        ALOGE("Invalid offset or range or both passed for decoding");
        ALOGE("offset = %d \t range = %d  \t Info.size() = %zu", offset, range, Info.size());
        return -1;
    }

    while (1) {
        if (frameID == Info.size() || frameID == (offset + range)) break;
        int64_t flags = (Info)[frameID].flags;
        int32_t size = (Info)[frameID].bytesCount;
        if (size < 0) {
            ALOGE("Size for the memory allocation is negative");
            return -1;
        }
        char *data = (char *)malloc(size);
        if (!data) {
            ALOGE("Insufficient memory to read frame");
            return -1;
        }

        eleStream.read(data, size);
        if (eleStream.gcount() != size) {
            if (data) {
                free(data);
                data = nullptr;
            }
            ALOGE("Invalid size read, requested: %d and read: %zu", size, eleStream.gcount());
            return -1;
        }

        if (flags == CODEC_CONFIG_FLAG && *inputBufferCount == 0) {
            status_t decoderErr = flacDecoder->parseMetadata((uint8_t *)data, size);
            if (decoderErr == WOULD_BLOCK) {
                ALOGV("process: parseMetadata is Blocking, Continue %d", decoderErr);
            } else if (decoderErr == OK) {
                *streamInfo = flacDecoder->getStreamInfo();
                if (streamInfo->sample_rate && streamInfo->max_blocksize && streamInfo->channels) {
                    *hasStreamInfo = true;
                }
                ALOGV("decoder configuration : %d Hz, %d channels, %d samples,"
                      " %d block size",
                      streamInfo->sample_rate, streamInfo->channels,
                      (int32_t)streamInfo->total_samples, streamInfo->max_blocksize);
            } else {
                ALOGE("FLACDecoder parseMetaData returns error %d", decoderErr);
                if (data) {
                    free(data);
                    data = nullptr;
                }
                return decoderErr;
            }
        } else {
            const size_t sampleSize = outputFloat ? sizeof(float) : sizeof(int16_t);
            size_t outSize = *hasStreamInfo
                    ? streamInfo->max_blocksize * streamInfo->channels * sampleSize
                    : kMaxBlockSize * FLACDecoder::kMaxChannels * sampleSize;

            void *out_buf = malloc(outSize);
            if (!out_buf) {
                if (data) {
                    free(data);
                    data = nullptr;
                }
                ALOGE("Output buffer allocation failed");
                return -1;
            }
            status_t decoderErr = flacDecoder->decodeOneFrame((uint8_t *)data, size, out_buf,
                                                               &outSize, outputFloat);
            if (decoderErr != OK) {
                ALOGE("decodeOneFrame returns error %d", decoderErr);
                if (data) {
                    free(data);
                    data = nullptr;
                }
                if (out_buf) {
                    free(out_buf);
                    out_buf = nullptr;
                }
                return decoderErr;
            }
            ostrm.write(reinterpret_cast<char *>(out_buf), outSize);
            free(out_buf);
            out_buf = nullptr;
        }
        (*inputBufferCount)++;
        frameID++;
        free(data);
        data = nullptr;
    }
    ALOGV("frameID=%d", frameID);
    return 0;
}

TEST_P(FLACDecoderTestRunner, CreateDeleteTest) {
    for (int32_t i = 0; i < kMaxCount; i++) {
        {
            auto impl = FLACDecoderSymphonia::Create();
            ASSERT_NE(impl, nullptr) << "FLACDecoderSymphonia Creation Failed";
        }
        {
            auto impl = FLACDecoder::Create();
            ASSERT_NE(impl, nullptr) << "FLACDecoder Creation Failed";
        }
    }
}

TEST_P(FLACDecoderTestRunner, FlushTest) {
    tuple<string /* InputFileName */, string /* InfoFileName */,
            bool /* outputfloat */> params = GetParam();

    string inputFileName = gEnv->getRes() + get<0>(params);
    string infoFileName = gEnv->getRes() + get<1>(params);
    bool outputFloat = get<2>(params);

    vector<FrameInfo> Info;
    getInfo(infoFileName, Info);

    for (bool useRust : {false, true}) {
        std::unique_ptr<FlacDecoderTestBase> flacDecoder;
        if (useRust) {
            auto impl = FLACDecoderSymphonia::Create();
            ASSERT_NE(impl, nullptr);
            flacDecoder = std::make_unique<FlacDecoderTestSymphonia>(std::move(impl));
        } else {
            auto impl = FLACDecoder::Create();
            ASSERT_NE(impl, nullptr);
            flacDecoder = std::make_unique<FlacDecoderTest>(std::move(impl));
        }

        ifstream eleStream(inputFileName, ifstream::binary);
        ASSERT_EQ(eleStream.is_open(), true);

        ofstream ostrm;
        ostrm.open(OUTPUT_FILE_NAME, std::ofstream::binary);
        ASSERT_EQ(ostrm.is_open(), true);

        bool hasStreamInfo = false;
        int32_t inputBufferCount = 0;
        TestStreamInfo streamInfo;
        memset(&streamInfo, 0, sizeof(streamInfo));

        int32_t status = processFlacDecoder(flacDecoder.get(), eleStream, Info, 0,
                Info.size() / 3, outputFloat, ostrm, &hasStreamInfo, &inputBufferCount,
                &streamInfo);
        ASSERT_EQ(status, 0) << "Test Failed. Decode returned error = " << status << endl;
        flacDecoder->flush();
        hasStreamInfo = false;
        status = processFlacDecoder(flacDecoder.get(), eleStream, Info, (Info.size() / 3),
                Info.size() - (Info.size() / 3), outputFloat, ostrm, &hasStreamInfo,
                &inputBufferCount, &streamInfo);
        ostrm.close();
        ASSERT_EQ(status, 0) << "Test Failed. Decode returned error = " << status << endl;
    }
}

TEST_P(FLACDecoderTestRunner, DecodeTest) {
    tuple<string /* InputFileName */, string /* InfoFileName */,
            bool /* outputfloat */> params = GetParam();

    string inputFileName = gEnv->getRes() + get<0>(params);
    string infoFileName = gEnv->getRes() + get<1>(params);
    bool outputFloat = get<2>(params);

    vector<FrameInfo> Info;
    getInfo(infoFileName, Info);

    for (bool useRust : {false, true}) {
        std::unique_ptr<FlacDecoderTestBase> flacDecoder;
        if (useRust) {
            auto impl = FLACDecoderSymphonia::Create();
            ASSERT_NE(impl, nullptr);
            flacDecoder = std::make_unique<FlacDecoderTestSymphonia>(std::move(impl));
        } else {
            auto impl = FLACDecoder::Create();
            ASSERT_NE(impl, nullptr);
            flacDecoder = std::make_unique<FlacDecoderTest>(std::move(impl));
        }

        ifstream eleStream(inputFileName, ifstream::binary);
        ASSERT_EQ(eleStream.is_open(), true);

        ofstream ostrm;
        ostrm.open(OUTPUT_FILE_NAME, std::ofstream::binary);
        ASSERT_EQ(ostrm.is_open(), true);

        bool hasStreamInfo = false;
        int32_t inputBufferCount = 0;
        TestStreamInfo streamInfo;
        memset(&streamInfo, 0, sizeof(streamInfo));

        int32_t status = processFlacDecoder(flacDecoder.get(), eleStream, Info, 0, Info.size(),
                outputFloat, ostrm, &hasStreamInfo, &inputBufferCount, &streamInfo);
        ostrm.close();
        ASSERT_EQ(status, 0) << "Test Failed. Decode returned error = " << status << endl;
    }
}

INSTANTIATE_TEST_SUITE_P(
        FLACDecoderTestAll, FLACDecoderTestRunner,
        ::testing::Values(make_tuple("bbb_flac_stereo_680kbps_48000hz.flac",
                                     "bbb_flac_stereo_680kbps_48000hz.info", true),
                          make_tuple("bbb_flac_stereo_680kbps_48000hz.flac",
                                     "bbb_flac_stereo_680kbps_48000hz.info", false),
                          make_tuple("bbb_flac_stereo_600kbps_44100hz.flac",
                                     "bbb_flac_stereo_600kbps_44100hz.info", true),
                          make_tuple("bbb_flac_stereo_600kbps_44100hz.flac",
                                     "bbb_flac_stereo_600kbps_44100hz.info", false)));

TEST_P(FLACDecoderTestRunner, ParseMetadataErrorTest) {
    tuple<string, string, bool> params = GetParam();
    string inputFileName = gEnv->getRes() + get<0>(params);
    string infoFileName = gEnv->getRes() + get<1>(params);

    vector<FrameInfo> Info;
    getInfo(infoFileName, Info);

    ifstream eleStream(inputFileName, ifstream::binary);
    ASSERT_EQ(eleStream.is_open(), true);

    int32_t configSize = -1;
    for (const auto& info : Info) {
        if (info.flags == CODEC_CONFIG_FLAG) {
            configSize = info.bytesCount;
            break;
        }
    }
    ASSERT_GT(configSize, 0);
    std::vector<uint8_t> configData(configSize);
    eleStream.read(reinterpret_cast<char*>(configData.data()), configSize);
    ASSERT_EQ(eleStream.gcount(), configSize);

    for (bool useRust : {false, true}) {
        std::unique_ptr<FlacDecoderTestBase> flacDecoder;
        if (useRust) {
            auto impl = FLACDecoderSymphonia::Create();
            ASSERT_NE(impl, nullptr);
            flacDecoder = std::make_unique<FlacDecoderTestSymphonia>(std::move(impl));
        } else {
            auto impl = FLACDecoder::Create();
            ASSERT_NE(impl, nullptr);
            flacDecoder = std::make_unique<FlacDecoderTest>(std::move(impl));
        }

        uint8_t badData[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
        status_t status = flacDecoder->parseMetadata(badData, sizeof(badData));
        EXPECT_NE(status, OK);

        if (useRust) {
            auto impl = FLACDecoderSymphonia::Create();
            flacDecoder = std::make_unique<FlacDecoderTestSymphonia>(std::move(impl));
        } else {
            auto impl = FLACDecoder::Create();
            flacDecoder = std::make_unique<FlacDecoderTest>(std::move(impl));
        }

        status = flacDecoder->parseMetadata(configData.data(), configData.size());
        ASSERT_EQ(status, OK);

        status = flacDecoder->parseMetadata(configData.data(), configData.size());
        EXPECT_NE(status, OK);
    }
}

TEST_P(FLACDecoderTestRunner, DecodeErrorTest) {
    tuple<string, string, bool> params = GetParam();
    string inputFileName = gEnv->getRes() + get<0>(params);
    string infoFileName = gEnv->getRes() + get<1>(params);

    vector<FrameInfo> Info;
    getInfo(infoFileName, Info);

    ifstream eleStream(inputFileName, ifstream::binary);
    ASSERT_EQ(eleStream.is_open(), true);

    int32_t configSize = -1;
    for (const auto& info : Info) {
        if (info.flags == CODEC_CONFIG_FLAG) {
            configSize = info.bytesCount;
            break;
        }
    }
    ASSERT_GT(configSize, 0);
    std::vector<uint8_t> configData(configSize);
    eleStream.read(reinterpret_cast<char*>(configData.data()), configSize);

    for (bool useRust : {false, true}) {
        std::unique_ptr<FlacDecoderTestBase> flacDecoder;
        if (useRust) {
            auto impl = FLACDecoderSymphonia::Create();
            flacDecoder = std::make_unique<FlacDecoderTestSymphonia>(std::move(impl));
        } else {
            auto impl = FLACDecoder::Create();
            flacDecoder = std::make_unique<FlacDecoderTest>(std::move(impl));
        }

        uint8_t badData[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
        uint8_t outBuf[kMaxBlockSize * FLACDecoder::kMaxChannels * sizeof(int16_t)];
        size_t outLen = sizeof(outBuf);
        status_t status = flacDecoder->decodeOneFrame(badData, sizeof(badData), outBuf, &outLen);
        if (useRust) {
            EXPECT_EQ(status, NO_INIT);
        } else {
            EXPECT_NE(status, OK);
        }

        // Re-create decoder to avoid contaminated state
        if (useRust) {
            auto impl = FLACDecoderSymphonia::Create();
            flacDecoder = std::make_unique<FlacDecoderTestSymphonia>(std::move(impl));
        } else {
            auto impl = FLACDecoder::Create();
            flacDecoder = std::make_unique<FlacDecoderTest>(std::move(impl));
        }

        status = flacDecoder->parseMetadata(configData.data(), configData.size());
        ASSERT_EQ(status, OK);

        outLen = sizeof(outBuf);
        status = flacDecoder->decodeOneFrame(badData, sizeof(badData), outBuf, &outLen);
        EXPECT_TRUE(status != OK || outLen == 0);
    }
}

} // namespace android

int main(int argc, char **argv) {
    gEnv = new FlacDecoderTestEnvironment();
    ::testing::AddGlobalTestEnvironment(gEnv);
    ::testing::InitGoogleTest(&argc, argv);
    int status = gEnv->initFromOptions(argc, argv);
    if (status == 0) {
        status = RUN_ALL_TESTS();
        ALOGV("Flac Decoder Test Result = %d\n", status);
    }
    return status;
}
