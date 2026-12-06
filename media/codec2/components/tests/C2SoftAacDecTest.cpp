/******************************************************************************
 *
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 *****************************************************************************/

#include <C2Component.h>
#include <C2ComponentFactory.h>
#include <C2Config.h>
#include <gtest/gtest.h>
#include <log/log.h>

#include <chrono>
#include <condition_variable>
#include <mutex>

#include "DrcPresModeWrap.h"

using namespace android;
extern "C" ::C2ComponentFactory* CreateCodec2Factory();
extern "C" void DestroyCodec2Factory(::C2ComponentFactory* factory);

class C2SoftAacDecTest : public ::testing::Test {
public:
    void SetUp() override {
        mFactory = CreateCodec2Factory();
        ASSERT_NE(mFactory, nullptr) << "CreateCodec2Factory returned null";
    }

    void TearDown() override {
        if (mFactory) {
            DestroyCodec2Factory(mFactory);
            mFactory = nullptr;
        }
    }

    c2_status_t createComponent(std::shared_ptr<C2Component>* const comp) {
        if (!mFactory) {
            return C2_NO_INIT;
        }
        return mFactory->createComponent(kPlaceholderId, comp, std::default_delete<C2Component>());
    }

    c2_status_t createInterface(std::shared_ptr<C2ComponentInterface>* const intf) {
        if (!mFactory) {
            return C2_NO_INIT;
        }
        return mFactory->createInterface(kPlaceholderId, intf,
                                         std::default_delete<C2ComponentInterface>());
    }

private:
    static constexpr ::c2_node_id_t kPlaceholderId = 0;
    ::C2ComponentFactory* mFactory = nullptr;
};

// Direct regression test for CDrcPresModeWrapper::submitStreamData(nullptr)
TEST_F(C2SoftAacDecTest, DrcWrapperNullStreamInfoTest) {
    CDrcPresModeWrapper drcWrap;
    // Prior to our fix, passing nullptr caused SIGSEGV inside submitStreamData.
    // This verifies that submitStreamData safely returns early.
    ASSERT_NO_FATAL_FAILURE(drcWrap.submitStreamData(nullptr));
}

// Test CDrcPresModeWrapper::submitStreamData with various stream configurations
TEST_F(C2SoftAacDecTest, DrcWrapperSubmitStreamDataVariations) {
    CDrcPresModeWrapper drcWrap;
    ASSERT_NO_FATAL_FAILURE(drcWrap.submitStreamData(nullptr));

    CStreamInfo streamInfo{};
    streamInfo.drcProgRefLev = 100;
    streamInfo.drcPresMode = 2;
    streamInfo.aacNumChannels = 6;
    streamInfo.numChannels = 2;  // stereo downmix
    drcWrap.submitStreamData(&streamInfo);
    drcWrap.update();

    // Mono downmix
    streamInfo.numChannels = 1;
    drcWrap.submitStreamData(&streamInfo);

    // No downmix
    streamInfo.aacNumChannels = 2;
    streamInfo.numChannels = 2;
    drcWrap.submitStreamData(&streamInfo);

    // Repeat with same stream info (no update branch)
    drcWrap.submitStreamData(&streamInfo);
}

// Interface creation and parameter query test
TEST_F(C2SoftAacDecTest, InterfaceQueryTest) {
    std::shared_ptr<C2ComponentInterface> interface;
    c2_status_t status = createInterface(&interface);
    ASSERT_EQ(status, C2_OK) << "Error in createInterface";
    ASSERT_NE(interface, nullptr) << "interface is null";

    std::unique_ptr<C2StreamSampleRateInfo::output> sampleRateParam =
            std::make_unique<C2StreamSampleRateInfo::output>();
    std::unique_ptr<C2StreamChannelCountInfo::output> channelCountParam =
            std::make_unique<C2StreamChannelCountInfo::output>();

    std::vector<C2FieldSupportedValuesQuery> validValueInfos = {
            C2FieldSupportedValuesQuery::Current(
                    C2ParamField(sampleRateParam.get(), &C2StreamSampleRateInfo::value)),
            C2FieldSupportedValuesQuery::Current(
                    C2ParamField(channelCountParam.get(), &C2StreamChannelCountInfo::value))};
    status = interface->querySupportedValues_vb(validValueInfos, C2_MAY_BLOCK);
    ASSERT_EQ(status, C2_OK) << "Error in querySupportedValues_vb";
    ASSERT_EQ(validValueInfos.size(), 2u);
}

// Regression test: Calling stop() immediately after createComponent without start()
TEST_F(C2SoftAacDecTest, UninitializedStopDoesNotCrash) {
    std::shared_ptr<C2Component> comp;
    c2_status_t status = createComponent(&comp);
    ASSERT_EQ(status, C2_OK);
    ASSERT_NE(comp, nullptr);

    // Calling stop() on uninitialized component triggers drainDecoder().
    // Prior to fixes, if uninitialized state reached submitStreamData(nullptr), it crashed.
    ASSERT_NO_FATAL_FAILURE(comp->stop());
}

// Regression test: Calling reset() immediately after createComponent
TEST_F(C2SoftAacDecTest, UninitializedResetDoesNotCrash) {
    std::shared_ptr<C2Component> comp;
    c2_status_t status = createComponent(&comp);
    ASSERT_EQ(status, C2_OK);
    ASSERT_NE(comp, nullptr);

    ASSERT_NO_FATAL_FAILURE(comp->reset());
}

// Regression test: Calling release() immediately after createComponent
TEST_F(C2SoftAacDecTest, UninitializedReleaseDoesNotCrash) {
    std::shared_ptr<C2Component> comp;
    c2_status_t status = createComponent(&comp);
    ASSERT_EQ(status, C2_OK);
    ASSERT_NE(comp, nullptr);

    ASSERT_NO_FATAL_FAILURE(comp->release());
}

// Stress test: Repeated sequential stop() and reset() calls
TEST_F(C2SoftAacDecTest, RepeatedStopAndResetDoNotCrash) {
    std::shared_ptr<C2Component> comp;
    c2_status_t status = createComponent(&comp);
    ASSERT_EQ(status, C2_OK);
    ASSERT_NE(comp, nullptr);

    for (int i = 0; i < 5; ++i) {
        ASSERT_NO_FATAL_FAILURE(comp->stop());
        ASSERT_NO_FATAL_FAILURE(comp->reset());
    }
}

// Stress test: Flushing uninitialized component
TEST_F(C2SoftAacDecTest, UninitializedFlushDoesNotCrash) {
    std::shared_ptr<C2Component> comp;
    c2_status_t status = createComponent(&comp);
    ASSERT_EQ(status, C2_OK);
    ASSERT_NE(comp, nullptr);

    std::list<std::unique_ptr<C2Work>> flushedWork;
    ASSERT_NO_FATAL_FAILURE(comp->flush_sm(C2Component::FLUSH_COMPONENT, &flushedWork));
}

// Regression test: Queueing work on uninitialized component
TEST_F(C2SoftAacDecTest, UninitializedQueueDoesNotCrash) {
    std::shared_ptr<C2Component> comp;
    c2_status_t status = createComponent(&comp);
    ASSERT_EQ(status, C2_OK);
    ASSERT_NE(comp, nullptr);

    std::list<std::unique_ptr<C2Work>> workList;
    ASSERT_NO_FATAL_FAILURE(comp->queue_nb(&workList));
}

struct DummyListener : public C2Component::Listener {
    virtual void onWorkDone_nb(std::weak_ptr<C2Component>,
                               std::list<std::unique_ptr<C2Work>>) override {}
    virtual void onTripped_nb(std::weak_ptr<C2Component>,
                              std::vector<std::shared_ptr<C2SettingResult>>) override {}
    virtual void onError_nb(std::weak_ptr<C2Component>, uint32_t) override {}
};

class WorkListener : public C2Component::Listener {
public:
    virtual void onWorkDone_nb(std::weak_ptr<C2Component>,
                               std::list<std::unique_ptr<C2Work>> workItems) override {
        std::unique_lock<std::mutex> lock(mMutex);
        mDoneCount += workItems.size();
        mCv.notify_all();
    }
    virtual void onTripped_nb(std::weak_ptr<C2Component>,
                              std::vector<std::shared_ptr<C2SettingResult>>) override {}
    virtual void onError_nb(std::weak_ptr<C2Component>, uint32_t) override {}

    bool waitForWorkDone(size_t count,
                         std::chrono::milliseconds timeout = std::chrono::milliseconds(2000)) {
        std::unique_lock<std::mutex> lock(mMutex);
        return mCv.wait_for(lock, timeout, [this, count] { return mDoneCount >= count; });
    }

private:
    std::mutex mMutex;
    std::condition_variable mCv;
    size_t mDoneCount = 0;
};

// Lifecycle test: Start, stop, and reset initialized AAC decoder component
TEST_F(C2SoftAacDecTest, StartAndStopComponent) {
    std::shared_ptr<C2Component> comp;
    c2_status_t status = createComponent(&comp);
    ASSERT_EQ(status, C2_OK);
    ASSERT_NE(comp, nullptr);

    comp->setListener_vb(std::make_shared<DummyListener>(), C2_MAY_BLOCK);
    status = comp->start();
    EXPECT_EQ(status, C2_OK);

    ASSERT_NO_FATAL_FAILURE(comp->stop());
    ASSERT_NO_FATAL_FAILURE(comp->reset());
}

// Lifecycle test: Start and release initialized AAC decoder component
TEST_F(C2SoftAacDecTest, StartAndReleaseComponent) {
    std::shared_ptr<C2Component> comp;
    c2_status_t status = createComponent(&comp);
    ASSERT_EQ(status, C2_OK);
    ASSERT_NE(comp, nullptr);

    comp->setListener_vb(std::make_shared<DummyListener>(), C2_MAY_BLOCK);
    status = comp->start();
    EXPECT_EQ(status, C2_OK);

    ASSERT_NO_FATAL_FAILURE(comp->release());
}

// Lifecycle test: Start and flush initialized AAC decoder component
TEST_F(C2SoftAacDecTest, StartAndFlushComponent) {
    std::shared_ptr<C2Component> comp;
    c2_status_t status = createComponent(&comp);
    ASSERT_EQ(status, C2_OK);
    ASSERT_NE(comp, nullptr);

    comp->setListener_vb(std::make_shared<DummyListener>(), C2_MAY_BLOCK);
    status = comp->start();
    EXPECT_EQ(status, C2_OK);

    std::list<std::unique_ptr<C2Work>> flushedWork;
    ASSERT_NO_FATAL_FAILURE(comp->flush_sm(C2Component::FLUSH_COMPONENT, &flushedWork));
    ASSERT_NO_FATAL_FAILURE(comp->stop());
}

// Work processing test: Queue EOS work to running component and verify completion
TEST_F(C2SoftAacDecTest, QueueWorkWhenRunning) {
    std::shared_ptr<C2Component> comp;
    c2_status_t status = createComponent(&comp);
    ASSERT_EQ(status, C2_OK);
    ASSERT_NE(comp, nullptr);

    auto listener = std::make_shared<WorkListener>();
    comp->setListener_vb(listener, C2_MAY_BLOCK);
    status = comp->start();
    EXPECT_EQ(status, C2_OK);

    std::list<std::unique_ptr<C2Work>> workList;
    std::unique_ptr<C2Work> work(new C2Work);
    work->input.flags = C2FrameData::FLAG_END_OF_STREAM;
    work->input.ordinal.timestamp = 0;
    work->input.ordinal.frameIndex = 0;
    work->worklets.emplace_back(new C2Worklet);
    workList.push_back(std::move(work));

    status = comp->queue_nb(&workList);
    EXPECT_EQ(status, C2_OK);

    EXPECT_TRUE(listener->waitForWorkDone(1));

    ASSERT_NO_FATAL_FAILURE(comp->stop());
    ASSERT_NO_FATAL_FAILURE(comp->reset());
}

// Test CDrcPresModeWrapper with 4096-frame USAC / xHE-AAC and 8-channel configurations
TEST_F(C2SoftAacDecTest, DrcWrapperMultichannelAndUSACConfigurations) {
    CDrcPresModeWrapper drcWrap;

    CStreamInfo streamInfo{};
    streamInfo.frameSize = 4096;
    streamInfo.numChannels = 8;
    streamInfo.aacNumChannels = 8;
    streamInfo.drcProgRefLev = 96;
    streamInfo.drcPresMode = 1;

    drcWrap.setParam(DRC_PRES_MODE_WRAP_DESIRED_TARGET, 96);
    drcWrap.setParam(DRC_PRES_MODE_WRAP_DESIRED_ATT_FACTOR, 127);
    drcWrap.setParam(DRC_PRES_MODE_WRAP_DESIRED_BOOST_FACTOR, 127);
    drcWrap.setParam(DRC_PRES_MODE_WRAP_DESIRED_HEAVY, 1);
    drcWrap.setParam(DRC_PRES_MODE_WRAP_ENCODER_TARGET, 96);

    ASSERT_NO_FATAL_FAILURE(drcWrap.submitStreamData(&streamInfo));
    ASSERT_NO_FATAL_FAILURE(drcWrap.update());

    // Test 6-channel configuration (5.1 surround)
    streamInfo.frameSize = 2048;
    streamInfo.numChannels = 6;
    streamInfo.aacNumChannels = 6;
    ASSERT_NO_FATAL_FAILURE(drcWrap.submitStreamData(&streamInfo));
    ASSERT_NO_FATAL_FAILURE(drcWrap.update());

    // Test downmix from 8 channels to stereo
    streamInfo.frameSize = 4096;
    streamInfo.aacNumChannels = 8;
    streamInfo.numChannels = 2;
    ASSERT_NO_FATAL_FAILURE(drcWrap.submitStreamData(&streamInfo));
    ASSERT_NO_FATAL_FAILURE(drcWrap.update());
}

// Stress test: Multiple start, flush, stop, and reset cycles in a loop
TEST_F(C2SoftAacDecTest, RepeatedStartFlushStopCycles) {
    std::shared_ptr<C2Component> comp;
    c2_status_t status = createComponent(&comp);
    ASSERT_EQ(status, C2_OK);
    ASSERT_NE(comp, nullptr);

    comp->setListener_vb(std::make_shared<DummyListener>(), C2_MAY_BLOCK);

    for (int i = 0; i < 5; ++i) {
        status = comp->start();
        EXPECT_EQ(status, C2_OK);

        std::list<std::unique_ptr<C2Work>> flushedWork;
        ASSERT_NO_FATAL_FAILURE(comp->flush_sm(C2Component::FLUSH_COMPONENT, &flushedWork));

        ASSERT_NO_FATAL_FAILURE(comp->stop());
        ASSERT_NO_FATAL_FAILURE(comp->reset());
    }
}

// Work processing test: Queue work with CODEC_CONFIG flag
TEST_F(C2SoftAacDecTest, QueueCodecConfigWork) {
    std::shared_ptr<C2Component> comp;
    c2_status_t status = createComponent(&comp);
    ASSERT_EQ(status, C2_OK);
    ASSERT_NE(comp, nullptr);

    auto listener = std::make_shared<WorkListener>();
    comp->setListener_vb(listener, C2_MAY_BLOCK);
    status = comp->start();
    EXPECT_EQ(status, C2_OK);

    std::list<std::unique_ptr<C2Work>> workList;
    std::unique_ptr<C2Work> work(new C2Work);
    work->input.flags = C2FrameData::FLAG_CODEC_CONFIG;
    work->input.ordinal.timestamp = 0;
    work->input.ordinal.frameIndex = 0;
    work->worklets.emplace_back(new C2Worklet);
    workList.push_back(std::move(work));

    status = comp->queue_nb(&workList);
    EXPECT_EQ(status, C2_OK);

    EXPECT_TRUE(listener->waitForWorkDone(1));

    ASSERT_NO_FATAL_FAILURE(comp->stop());
    ASSERT_NO_FATAL_FAILURE(comp->reset());
}

// Work processing test: Queue multiple consecutive work items
TEST_F(C2SoftAacDecTest, QueueMultipleWorkItems) {
    std::shared_ptr<C2Component> comp;
    c2_status_t status = createComponent(&comp);
    ASSERT_EQ(status, C2_OK);
    ASSERT_NE(comp, nullptr);

    auto listener = std::make_shared<WorkListener>();
    comp->setListener_vb(listener, C2_MAY_BLOCK);
    status = comp->start();
    EXPECT_EQ(status, C2_OK);

    constexpr size_t kNumWorks = 5;
    std::list<std::unique_ptr<C2Work>> workList;
    for (size_t i = 0; i < kNumWorks; ++i) {
        std::unique_ptr<C2Work> work(new C2Work);
        work->input.flags = (i == kNumWorks - 1) ? C2FrameData::FLAG_END_OF_STREAM
                                                 : (C2FrameData::flags_t)0;
        work->input.ordinal.timestamp = i * 20000;
        work->input.ordinal.frameIndex = i;
        work->worklets.emplace_back(new C2Worklet);
        workList.push_back(std::move(work));
    }

    status = comp->queue_nb(&workList);
    EXPECT_EQ(status, C2_OK);

    EXPECT_TRUE(listener->waitForWorkDone(kNumWorks));

    ASSERT_NO_FATAL_FAILURE(comp->stop());
    ASSERT_NO_FATAL_FAILURE(comp->reset());
}

// Work processing test: Stop component immediately after queueing work
// (tests mid-stream stop & drain)
TEST_F(C2SoftAacDecTest, StopMidStreamAfterQueueingWork) {
    std::shared_ptr<C2Component> comp;
    c2_status_t status = createComponent(&comp);
    ASSERT_EQ(status, C2_OK);
    ASSERT_NE(comp, nullptr);

    auto listener = std::make_shared<WorkListener>();
    comp->setListener_vb(listener, C2_MAY_BLOCK);
    status = comp->start();
    EXPECT_EQ(status, C2_OK);

    std::list<std::unique_ptr<C2Work>> workList;
    for (size_t i = 0; i < 3; ++i) {
        std::unique_ptr<C2Work> work(new C2Work);
        work->input.flags = (C2FrameData::flags_t)0;
        work->input.ordinal.timestamp = i * 20000;
        work->input.ordinal.frameIndex = i;
        work->worklets.emplace_back(new C2Worklet);
        workList.push_back(std::move(work));
    }

    status = comp->queue_nb(&workList);
    EXPECT_EQ(status, C2_OK);

    // Stop immediately without waiting for all work items to complete
    ASSERT_NO_FATAL_FAILURE(comp->stop());
    ASSERT_NO_FATAL_FAILURE(comp->reset());
}

// Work processing test: Flush component immediately after queueing work
// (tests mid-stream flush & drain)
TEST_F(C2SoftAacDecTest, FlushMidStreamAfterQueueingWork) {
    std::shared_ptr<C2Component> comp;
    c2_status_t status = createComponent(&comp);
    ASSERT_EQ(status, C2_OK);
    ASSERT_NE(comp, nullptr);

    auto listener = std::make_shared<WorkListener>();
    comp->setListener_vb(listener, C2_MAY_BLOCK);
    status = comp->start();
    EXPECT_EQ(status, C2_OK);

    std::list<std::unique_ptr<C2Work>> workList;
    for (size_t i = 0; i < 3; ++i) {
        std::unique_ptr<C2Work> work(new C2Work);
        work->input.flags = (C2FrameData::flags_t)0;
        work->input.ordinal.timestamp = i * 20000;
        work->input.ordinal.frameIndex = i;
        work->worklets.emplace_back(new C2Worklet);
        workList.push_back(std::move(work));
    }

    status = comp->queue_nb(&workList);
    EXPECT_EQ(status, C2_OK);

    std::list<std::unique_ptr<C2Work>> flushedWork;
    ASSERT_NO_FATAL_FAILURE(comp->flush_sm(C2Component::FLUSH_COMPONENT, &flushedWork));

    ASSERT_NO_FATAL_FAILURE(comp->stop());
    ASSERT_NO_FATAL_FAILURE(comp->reset());
}

// Lifecycle test: Start, queue work, stop, reset, repeated multiple times
TEST_F(C2SoftAacDecTest, MultipleStartStopCyclesWithWork) {
    std::shared_ptr<C2Component> comp;
    c2_status_t status = createComponent(&comp);
    ASSERT_EQ(status, C2_OK);
    ASSERT_NE(comp, nullptr);

    auto listener = std::make_shared<WorkListener>();
    comp->setListener_vb(listener, C2_MAY_BLOCK);

    for (int cycle = 0; cycle < 3; ++cycle) {
        status = comp->start();
        EXPECT_EQ(status, C2_OK);

        std::list<std::unique_ptr<C2Work>> workList;
        std::unique_ptr<C2Work> work(new C2Work);
        work->input.flags = C2FrameData::FLAG_END_OF_STREAM;
        work->input.ordinal.timestamp = cycle * 100000;
        work->input.ordinal.frameIndex = cycle;
        work->worklets.emplace_back(new C2Worklet);
        workList.push_back(std::move(work));

        status = comp->queue_nb(&workList);
        EXPECT_EQ(status, C2_OK);

        EXPECT_TRUE(listener->waitForWorkDone(cycle + 1));

        ASSERT_NO_FATAL_FAILURE(comp->stop());
        ASSERT_NO_FATAL_FAILURE(comp->reset());
    }
}

int main(int argc, char** argv) {
    ::testing::InitGoogleTest(&argc, argv);
    int status = RUN_ALL_TESTS();
    ALOGV("Test result = %d\n", status);
    return status;
}
