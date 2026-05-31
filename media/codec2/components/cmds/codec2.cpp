/*
 * Copyright (C) 2017 The Android Open Source Project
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

#include <inttypes.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/stat.h>

#include <thread>
#include <atomic>
#include <mutex>
#include <condition_variable>
#include <list>
#include <vector>
#include <memory>
#include <functional>

//#define LOG_NDEBUG 0
#define LOG_TAG "codec2"
#include <log/log.h>

#include <binder/IServiceManager.h>
#include <binder/ProcessState.h>
#include <datasource/DataSourceFactory.h>
#include <media/DataSource.h>
#include <mediadrm/ICrypto.h>
#include <media/IMediaHTTPService.h>
#include <media/stagefright/MediaSource.h>
#include <media/stagefright/foundation/ABuffer.h>
#include <media/stagefright/foundation/ALooper.h>
#include <media/stagefright/foundation/AMessage.h>
#include <media/stagefright/foundation/AUtils.h>
#include <media/stagefright/MediaDefs.h>
#include <media/stagefright/MediaErrors.h>
#include <media/stagefright/MediaExtractorFactory.h>
#include <media/stagefright/MetaData.h>
#include <media/stagefright/Utils.h>

#include <gui/BufferItemConsumer.h>
#include <gui/Surface.h>
#include <gui/SurfaceComposerClient.h>

#include <C2AllocatorGralloc.h>
#include <C2Buffer.h>
#include <C2BufferPriv.h>
#include <C2Component.h>
#include <C2Config.h>
#include <C2Debug.h>
#include <C2PlatformSupport.h>
#include <C2Work.h>

#include <codec2/hidl/client.h>

#include "HeadlessSurface.h"

using namespace android;
using namespace std::chrono_literals;

namespace {

class LinearBuffer : public C2Buffer {
public:
    explicit LinearBuffer(const std::shared_ptr<C2LinearBlock> &block)
        : C2Buffer({ block->share(block->offset(), block->size(), ::C2Fence()) }) {}
};

class Listener;


// SimplePlayer is a headless playback tool used for testing Codec2 components.
// It uses BufferItemConsumer to consume buffers in memory without rendering to a screen.
// It plays only avc video using default Android swcodec, other formats and/or
// other HALs are not supported.
class SimplePlayer : public std::enable_shared_from_this<SimplePlayer> {
public:
    static std::shared_ptr<SimplePlayer> Create();
    ~SimplePlayer();

    void init();

    void onWorkDone(std::weak_ptr<Codec2Client::Component> component,
                    std::list<std::unique_ptr<C2Work>>& workItems);
    void onTripped(std::weak_ptr<Codec2Client::Component> component,
                   std::vector<std::shared_ptr<C2SettingResult>> settingResults);
    void onError(std::weak_ptr<Codec2Client::Component> component, uint32_t errorCode);

    void play(const sp<IMediaSource> &source);

private:
    SimplePlayer();
    c2_status_t initComponent(C2BlockPool::local_id_t *poolId);
    c2_status_t setupOutputSurface(C2BlockPool::local_id_t poolId);
    void runRenderLoop(std::atomic_bool &running);
    void runInputLoop(const sp<IMediaSource> &source,
                      sp<ABuffer> &csd0,
                      sp<ABuffer> &csd1,
                      long &numFrames,
                      int64_t &timestamp);

    typedef std::unique_lock<std::mutex> ULock;

    std::shared_ptr<Listener> mListener;
    std::shared_ptr<Codec2Client::Component> mComponent;

    std::atomic_int mLinearPoolId;

    std::shared_ptr<C2Allocator> mAllocIon;
    std::shared_ptr<C2BlockPool> mLinearPool;

    std::mutex mQueueLock;
    std::condition_variable mQueueCondition;
    std::list<std::unique_ptr<C2Work>> mWorkQueue;

    std::mutex mProcessedLock;
    std::condition_variable mProcessedCondition;
    std::list<std::unique_ptr<C2Work>> mProcessedWork;

    std::shared_ptr<HeadlessSurface> mOutputSurface;
};

class Listener : public Codec2Client::Listener {
public:
    explicit Listener(std::weak_ptr<SimplePlayer> thiz) : mThis(thiz) {}
    virtual ~Listener() = default;

    virtual void onWorkDone(
            const std::weak_ptr<Codec2Client::Component>& component,
            std::list<std::unique_ptr<C2Work>>& workItems) override {
        if (auto parent = mThis.lock()) {
            parent->onWorkDone(component, workItems);
        } else {
            ALOGW("Listener::onWorkDone: SimplePlayer is dead");
        }
    }

    virtual void onTripped(
            const std::weak_ptr<Codec2Client::Component>& component,
            const std::vector<std::shared_ptr<C2SettingResult>>& settingResults) override {
        if (auto parent = mThis.lock()) {
            parent->onTripped(component, settingResults);
        } else {
            ALOGW("Listener::onTripped: SimplePlayer is dead");
        }
    }

    virtual void onError(
            const std::weak_ptr<Codec2Client::Component>& component,
            uint32_t errorCode) override {
        if (auto parent = mThis.lock()) {
            parent->onError(component, errorCode);
        } else {
            ALOGW("Listener::onError: SimplePlayer is dead");
        }
    }

    virtual void onDeath(const std::weak_ptr<Codec2Client::Component>& component) override {
        (void)component;
        ALOGE("Component died");
    }

    virtual void onInputBufferDone(uint64_t frameIndex, size_t arrayIndex) override {
        (void)frameIndex;
        (void)arrayIndex;
    }

    virtual void onFrameRendered(
            uint64_t bufferQueueId, int32_t slotId, int64_t timestampNs) override {
        (void)bufferQueueId;
        (void)slotId;
        (void)timestampNs;
    }

private:
    const std::weak_ptr<SimplePlayer> mThis;
};

std::shared_ptr<SimplePlayer> SimplePlayer::Create() {
    return std::shared_ptr<SimplePlayer>(new SimplePlayer());
}

SimplePlayer::SimplePlayer()
    : mLinearPoolId(C2BlockPool::PLATFORM_START) {
}

void SimplePlayer::init() {
    if (mComponent) {
        mComponent->release();
        mComponent.reset();
    }
    mListener.reset();
    mOutputSurface.reset();
    mLinearPool.reset();
    mAllocIon.reset();

    {
        ULock l(mQueueLock);
        mWorkQueue.clear();
    }
    {
        ULock l(mProcessedLock);
        mProcessedWork.clear();
    }

    mListener = std::make_shared<Listener>(weak_from_this());

    std::shared_ptr<C2AllocatorStore> store = GetCodec2PlatformAllocatorStore();
    CHECK_EQ(store->fetchAllocator(C2AllocatorStore::DEFAULT_LINEAR, &mAllocIon), C2_OK);
    C2PooledBlockPool::BufferPoolVer bpVer = Codec2Client::IsAidlSelected() ?
            C2PooledBlockPool::VER_AIDL2 : C2PooledBlockPool::VER_HIDL;
    mLinearPool = std::make_shared<C2PooledBlockPool>(mAllocIon, mLinearPoolId++, bpVer);

    mOutputSurface = HeadlessSurface::Create();
}

SimplePlayer::~SimplePlayer() {
}

void SimplePlayer::onWorkDone(
        std::weak_ptr<Codec2Client::Component> component,
        std::list<std::unique_ptr<C2Work>>& workItems) {
    ALOGV("SimplePlayer::onWorkDone");
    (void) component;
    ULock l(mProcessedLock);
    for (auto & item : workItems) {
        mProcessedWork.push_back(std::move(item));
    }
    mProcessedCondition.notify_all();
}

void SimplePlayer::onTripped(
        std::weak_ptr<Codec2Client::Component> component,
        std::vector<std::shared_ptr<C2SettingResult>> settingResults) {
    (void) component;
    (void) settingResults;
}

void SimplePlayer::onError(
        std::weak_ptr<Codec2Client::Component> component, uint32_t errorCode) {
    (void) component;
    (void) errorCode;
}

c2_status_t SimplePlayer::initComponent(C2BlockPool::local_id_t *poolId) {
    c2_status_t status = Codec2Client::CreateComponentByName(
            "c2.android.avc.decoder", mListener, &mComponent);

    if (status != C2_OK) {
        fprintf(stderr, "Failed to create component: %d\n", status);
        return status;
    }

    // Create block pool and set output surface
    *poolId = C2BlockPool::BASIC_GRAPHIC;
    std::shared_ptr<Codec2Client::Configurable> configurable;

    // On AIDL, we must use IGBA allocator for output surface
    bool aidlSelected = Codec2Client::IsAidlSelected();
    ALOGD("Codec2Client::IsAidlSelected() returned: %d", aidlSelected);

    C2Allocator::id_t allocatorId = aidlSelected ?
            C2PlatformAllocatorStore::IGBA : C2PlatformAllocatorStore::BUFFERQUEUE;

    status = mComponent->createBlockPool(allocatorId, poolId, &configurable);
    if (status != C2_OK) {
        fprintf(stderr, "Failed to create block pool: %d\n", status);
        return status;
    }

    // Configure output block pool ID
    std::unique_ptr<C2PortBlockPoolsTuning::output> poolIdsTuning =
            C2PortBlockPoolsTuning::output::AllocUnique({*poolId});
    std::vector<std::unique_ptr<C2SettingResult>> failures;
    std::vector<C2Param*> params{poolIdsTuning.get()};
    status = mComponent->config(params, C2_DONT_BLOCK, &failures);
    if (status != C2_OK) {
        fprintf(stderr, "Failed to configure output block pool: %d\n", status);
        return status;
    }

    mComponent->start();
    return C2_OK;
}

c2_status_t SimplePlayer::setupOutputSurface(C2BlockPool::local_id_t poolId) {
    // Query output slot requirements dynamically from component (called in EXECUTING state)
    // We query them in separate calls because some software decoders might not support
    // reorder depth natively (returns C2_BAD_INDEX), which would cause a combined query to fail.
    C2PortReorderBufferDepthTuning::output reorderDepth;
    c2_status_t reorder_status = mComponent->query(
            { &reorderDepth },
            {},
            C2_DONT_BLOCK,
            nullptr);

    uint32_t reorderDepthValue = 0;
    if (reorder_status == C2_OK && reorderDepth) {
        reorderDepthValue = reorderDepth.value;
        ALOGD("Reorder depth query successful: %u", reorderDepthValue);
    } else {
        ALOGD("Reorder depth query failed/unsupported: %d. Using fallback 0.", reorder_status);
        reorderDepthValue = 0; // Default soft avc dec does not explicitly buffer for reordering
    }

    C2PortActualDelayTuning::output outputDelay(0);
    c2_status_t delay_status = mComponent->query(
            { &outputDelay },
            {},
            C2_DONT_BLOCK,
            nullptr);

    uint32_t outputDelayValue = 0;
    if (delay_status == C2_OK && outputDelay) {
        outputDelayValue = outputDelay.value;
        ALOGD("Output delay query successful: %u", outputDelayValue);
    } else {
        ALOGW("Output delay query failed: %d. Using default fallback 8.", delay_status);
        outputDelayValue = 8; // Standard softavc dec output delay is 8
    }

    constexpr int kSmoothnessFactor = 4;
    constexpr int kRenderingDepth = 0; // Headless playback requires 0 rendering depth

    int maxDequeueBuffers = outputDelayValue + kSmoothnessFactor +
            reorderDepthValue + kRenderingDepth;
    ALOGD("Configuring output surface maxDequeueBuffers dynamically to: %d", maxDequeueBuffers);

    mOutputSurface->configure(maxDequeueBuffers, 0 /* dequeueTimeoutNs */);
    std::weak_ptr<Codec2Client::Component> weakComponent = mComponent;
    mOutputSurface->setCallback([weakComponent](uint32_t generation) {
        auto comp = weakComponent.lock();
        if (comp) {
            comp->onBufferReleasedFromOutputSurface(generation);
        }
    });
    c2_status_t status = mComponent->setOutputSurface(
            poolId,
            mOutputSurface->getSurface(),
            mOutputSurface->getGeneration(),
            maxDequeueBuffers);
    if (status != C2_OK) {
        fprintf(stderr, "Failed to set output surface: %d\n", status);
        return status;
    }
    return C2_OK;
}

void SimplePlayer::runRenderLoop(std::atomic_bool &running) {
    while (running) {
        std::unique_ptr<C2Work> work;
        {
            ULock l(mProcessedLock);
            if (mProcessedWork.empty()) {
                mProcessedCondition.wait_for(l, 100ms);
                if (mProcessedWork.empty()) {
                    continue;
                }
            }
            work.swap(mProcessedWork.front());
            mProcessedWork.pop_front();
        }
        bool eos = work->worklets.front()->output.flags & C2FrameData::FLAG_END_OF_STREAM;
        long long frameIndex = work->worklets.front()->output.ordinal.frameIndex.peekll();
        ALOGV("Render: Frame #%lld%s", frameIndex, eos ? " (EOS)" : "");
        if (!work->worklets.front()->output.buffers.empty()) {
            const std::shared_ptr<C2Buffer> &output =
                    work->worklets.front()->output.buffers[0];
            if (output) {
                const C2ConstGraphicBlock block = output->data().graphicBlocks().front();
                C2Fence c2fence = block.fence();
                sp<Fence> fence = Fence::NO_FENCE;
                if (c2fence.isHW()) {
                    fence = sp<Fence>::make(c2fence.fd());
                }

#if COM_ANDROID_GRAPHICS_LIBGUI_FLAGS(WB_MEDIA_MIGRATION)
                SurfaceQueueBufferInput qbi;
                qbi.fence = fence;
                qbi.dataSpace = HAL_DATASPACE_UNKNOWN;
                qbi.timestamp =
                        (work->worklets.front()->output.ordinal.timestamp * 1000ll).peekll();
                qbi.crop = Rect(block.crop().left, block.crop().top,
                                block.crop().right(), block.crop().bottom());
                qbi.scalingMode = NATIVE_WINDOW_SCALING_MODE_SCALE_TO_WINDOW;
                qbi.transform = 0;
                qbi.stickyTransform = 0;

                SurfaceQueueBufferOutput qbo;
                mComponent->queueToOutputSurface(block, qbi, &qbo);
#else
                IGraphicBufferProducer::QueueBufferInput qbi( // NOLINT
                        (work->worklets.front()->output.ordinal.timestamp * 1000ll).peekll(),
                        false, // droppable
                        HAL_DATASPACE_UNKNOWN,
                        Rect(block.crop().left, block.crop().top,
                             block.crop().right(), block.crop().bottom()),
                        NATIVE_WINDOW_SCALING_MODE_SCALE_TO_WINDOW,
                        0, // transform
                        fence, 0);
                IGraphicBufferProducer::QueueBufferOutput qbo; // NOLINT
                mComponent->queueToOutputSurface(block, qbi, &qbo);
#endif
            }
        }

        work->input.buffers.clear();
        work->worklets.clear();

        {
            ULock l(mQueueLock);
            mWorkQueue.push_back(std::move(work));
            mQueueCondition.notify_all();
        }

        if (eos) {
            ALOGD("Render thread saw EOS, exiting loop");
            break;
        }
    }
    ALOGV("render loop finished");
}

void SimplePlayer::runInputLoop(
        const sp<IMediaSource> &source,
        sp<ABuffer> &csd0,
        sp<ABuffer> &csd1,
        long &numFrames,
        int64_t &timestamp) {
    C2PooledBlockPool::BufferPoolVer bpVer = Codec2Client::IsAidlSelected() ?
            C2PooledBlockPool::VER_AIDL2 : C2PooledBlockPool::VER_HIDL;
    mLinearPool.reset(new C2PooledBlockPool(mAllocIon, mLinearPoolId++, bpVer));

    for (;;) {
        size_t size = 0u;
        void *data = nullptr;
        MediaBufferBase *buffer = nullptr;
        sp<ABuffer> csd;
        if (csd0 != nullptr) {
            timestamp = 0;
            csd = csd0;
            csd0 = nullptr;
        } else if (csd1 != nullptr) {
            timestamp = 0;
            csd = csd1;
            csd1 = nullptr;
        } else {
            status_t err = source->read(&buffer);
            if (err != OK) {
                CHECK(buffer == nullptr);

                if (err == INFO_FORMAT_CHANGED) {
                    continue;
                }

                break;
            }
            MetaDataBase &meta = buffer->meta_data();
            CHECK(meta.findInt64(kKeyTime, &timestamp));

            size = buffer->size();
            data = buffer->data();
        }

        if (csd != nullptr) {
            size = csd->size();
            data = csd->data();
        }

        // Prepare C2Work

        std::unique_ptr<C2Work> work;
        while (!work) {
            ULock l(mQueueLock);
            if (!mWorkQueue.empty()) {
                work.swap(mWorkQueue.front());
                mWorkQueue.pop_front();
            } else {
                mQueueCondition.wait_for(l, 100ms);
            }
        }
        work->input.flags = (C2FrameData::flags_t)0;
        work->input.ordinal.timestamp = timestamp;
        work->input.ordinal.frameIndex = numFrames;

        std::shared_ptr<C2LinearBlock> block;
        mLinearPool->fetchLinearBlock(
                size,
                { C2MemoryUsage::CPU_READ, C2MemoryUsage::CPU_WRITE },
                &block);
        C2WriteView view = block->map().get();
        if (view.error() != C2_OK) {
            fprintf(stderr, "C2LinearBlock::map() failed : %d", view.error());
            break;
        }
        memcpy(view.base(), data, size);

        work->input.buffers.clear();
        work->input.buffers.emplace_back(new LinearBuffer(block));
        work->worklets.clear();
        work->worklets.emplace_back(new C2Worklet);

        std::list<std::unique_ptr<C2Work>> items;
        items.push_back(std::move(work));

        ALOGV("Frame #%ld size = %zu", numFrames, size);
        // DO THE DECODING
        c2_status_t queue_status = mComponent->queue(&items);
        if (buffer) {
            buffer->release();
            buffer = nullptr;
        }
        if (queue_status != C2_OK) {
            fprintf(stderr, "Failed to queue work for frame %ld: %d\n",
                    numFrames, queue_status);
            break;
        }
        ++numFrames;
    }
    ALOGV("main loop finished");
}

void SimplePlayer::play(const sp<IMediaSource> &source) {
    ALOGV("SimplePlayer::play");
    init();
    sp<AMessage> format;
    (void) convertMetaDataToMessage(source->getFormat(), &format);

    sp<ABuffer> csd0, csd1;
    format->findBuffer("csd-0", &csd0);
    format->findBuffer("csd-1", &csd1);

    status_t err = source->start();

    if (err != OK) {
        fprintf(stderr, "source returned error %d (0x%08x)\n", err, err);
        return;
    }

    C2BlockPool::local_id_t poolId;
    if (initComponent(&poolId) != C2_OK) {
        return;
    }

    if (setupOutputSurface(poolId) != C2_OK) {
        return;
    }

    // Use enough number of buffers to absorb any avc output delay
    // including interlaced.
    const int kWorkQueueSize = 64;

    for (int i = 0; i < kWorkQueueSize; ++i) {
        mWorkQueue.emplace_back(new C2Work);
    }

    std::atomic_bool running(true);
    std::thread surfaceThread([this, &running]() {
        runRenderLoop(running);
    });

    long numFrames = 0;
    int64_t timestamp = 0;
    runInputLoop(source, csd0, csd1, numFrames, timestamp);
    source->stop();

    // Queue an empty work with EOS flag to drain the decoder pipeline
    std::unique_ptr<C2Work> eosWork;
    while (!eosWork) {
        ULock l(mQueueLock);
        if (!mWorkQueue.empty()) {
            eosWork.swap(mWorkQueue.front());
            mWorkQueue.pop_front();
        } else {
            mQueueCondition.wait_for(l, 100ms);
        }
    }
    eosWork->input.flags = C2FrameData::FLAG_END_OF_STREAM;
    eosWork->input.ordinal.timestamp = timestamp;
    eosWork->input.ordinal.frameIndex = numFrames;
    eosWork->input.buffers.clear();
    eosWork->worklets.clear();
    eosWork->worklets.emplace_back(new C2Worklet);

    std::list<std::unique_ptr<C2Work>> eosItems;
    eosItems.push_back(std::move(eosWork));

    bool eosQueued = false;
    ALOGV("Queueing EOS Frame #%ld", numFrames);
    c2_status_t eos_status = mComponent->queue(&eosItems);
    if (eos_status != C2_OK) {
        fprintf(stderr, "Failed to queue EOS work: %d\n", eos_status);
    } else {
        eosQueued = true;
    }
    ++numFrames;

    if (!eosQueued) {
        // Force stop the rendering thread if we failed to queue EOS
        running.store(false);
    }
    surfaceThread.join();

    mComponent->release();
    mComponent.reset();
    if (eosQueued) {
        printf("%ld frames processed including csd and eos", numFrames);
    }
}

}  // namespace

static void usage(const char *me) {
    fprintf(stderr, "usage: %s [options] [input_filename]\n", me);
    fprintf(stderr, "       -h(elp)\n");
}

int main(int argc, char **argv) {
    android::ProcessState::self()->startThreadPool();

    int res;
    while ((res = getopt(argc, argv, "h")) >= 0) {
        switch (res) {
            case 'h':
            default:
            {
                usage(argv[0]);
                exit(1);
                break;
            }
        }
    }

    argc -= optind;
    argv += optind;

    if (argc < 1) {
        fprintf(stderr, "No input file specified\n");
        return 1;
    }

    status_t err = OK;
    std::shared_ptr<SimplePlayer> player = SimplePlayer::Create();

    for (int k = 0; k < argc && err == OK; ++k) {
        const char *filename = argv[k];

        sp<DataSource> dataSource = DataSourceFactory::getInstance()->CreateFromURI(
                nullptr /* httpService */, filename);

        if (strncasecmp(filename, "sine:", 5) && dataSource == nullptr) {
            fprintf(stderr, "Unable to create data source.\n");
            return 1;
        }

        Vector<sp<IMediaSource> > mediaSources;
        sp<IMediaSource> mediaSource;

        sp<IMediaExtractor> extractor = MediaExtractorFactory::Create(dataSource);

        if (extractor == nullptr) {
            fprintf(stderr, "could not create extractor.\n");
            return -1;
        }

        sp<MetaData> meta = extractor->getMetaData();

        if (meta != nullptr) {
            const char *mime;
            if (!meta->findCString(kKeyMIMEType, &mime)) {
                fprintf(stderr, "extractor did not provide MIME type.\n");
                return -1;
            }
        }

        size_t numTracks = extractor->countTracks();

        size_t i;
        for (i = 0; i < numTracks; ++i) {
            meta = extractor->getTrackMetaData(i, 0);

            if (meta == nullptr) {
                break;
            }
            const char *mime;
            meta->findCString(kKeyMIMEType, &mime);

            // Allow only avc since this is for simple swcodec test purpose.
            if (!strncasecmp(mime, "video/avc", 9)) {
                break;
            }

            meta = nullptr;
        }

        if (meta == nullptr) {
            fprintf(stderr, "No AVC track found.\n");
            return -1;
        }

        mediaSource = extractor->getTrack(i);
        if (mediaSource == nullptr) {
            fprintf(stderr, "skip NULL track %zu, total tracks %zu.\n", i, numTracks);
            return -1;
        }

        player->play(mediaSource);
    }

    return 0;
}
