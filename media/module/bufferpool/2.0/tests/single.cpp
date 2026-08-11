/*
 * Copyright (C) 2018 The Android Open Source Project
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

#define LOG_TAG "buffferpool_unit_test"

#include <gtest/gtest.h>

#include <android-base/logging.h>
#include <binder/ProcessState.h>
#include <bufferpool/ClientManager.h>
#include <android/hardware/media/bufferpool/2.0/IAccessor.h>
#include <android/hardware/media/bufferpool/2.0/IConnection.h>
#include <android/hardware/media/bufferpool/2.0/types.h>
#include <hidl/HidlSupport.h>
#include <hidl/HidlTransportSupport.h>
#include <hidl/LegacySupport.h>
#include <hidl/Status.h>
#include <unistd.h>
#include <iostream>
#include <memory>
#include <vector>
#include "allocator.h"
#include "../Accessor.h"

using android::sp;
using android::hardware::hidl_handle;
using android::hardware::media::bufferpool::V2_0::BufferStatus;
using android::hardware::media::bufferpool::V2_0::BufferStatusMessage;
using android::hardware::media::bufferpool::V2_0::IAccessor;
using android::hardware::media::bufferpool::V2_0::IConnection;
using android::hardware::media::bufferpool::V2_0::ResultStatus;
using android::hardware::media::bufferpool::V2_0::implementation::Accessor;
using android::hardware::media::bufferpool::V2_0::implementation::BufferId;
using android::hardware::media::bufferpool::V2_0::implementation::BufferStatusQueue;
using android::hardware::media::bufferpool::V2_0::implementation::BufferInvalidationQueue;
using android::hardware::media::bufferpool::V2_0::implementation::ClientManager;
using android::hardware::media::bufferpool::V2_0::implementation::ConnectionId;
using android::hardware::media::bufferpool::V2_0::implementation::TransactionId;
using android::hardware::media::bufferpool::BufferPoolData;

namespace {

// Number of iteration for buffer allocation test.
constexpr static int kNumAllocationTest = 3;

// Number of iteration for buffer recycling test.
constexpr static int kNumRecycleTest = 3;

// media.bufferpool test setup
class BufferpoolSingleTest : public ::testing::Test {
 public:
  virtual void SetUp() override {
    ResultStatus status;
    mConnectionValid = false;

    mManager = ClientManager::getInstance();
    ASSERT_NE(mManager, nullptr);

    mAllocator = std::make_shared<TestBufferPoolAllocator>();
    ASSERT_TRUE((bool)mAllocator);

    status = mManager->create(mAllocator, &mConnectionId);
    ASSERT_TRUE(status == ResultStatus::OK);

    mConnectionValid = true;

    status = mManager->registerSender(mManager, mConnectionId, &mReceiverId);
    ASSERT_TRUE(status == ResultStatus::ALREADY_EXISTS &&
                mReceiverId == mConnectionId);
  }

  virtual void TearDown() override {
    if (mConnectionValid) {
      mManager->close(mConnectionId);
    }
  }

 protected:
  static void description(const std::string& description) {
    RecordProperty("description", description);
  }

  android::sp<ClientManager> mManager;
  std::shared_ptr<BufferPoolAllocator> mAllocator;
  bool mConnectionValid;
  ConnectionId mConnectionId;
  ConnectionId mReceiverId;

};

// Buffer allocation test.
// Check whether each buffer allocation is done successfully with
// unique buffer id.
TEST_F(BufferpoolSingleTest, AllocateBuffer) {
  ResultStatus status;
  std::vector<uint8_t> vecParams;
  getTestAllocatorParams(&vecParams);

  std::shared_ptr<BufferPoolData> buffer[kNumAllocationTest];
  native_handle_t *allocHandle = nullptr;
  for (int i = 0; i < kNumAllocationTest; ++i) {
    status = mManager->allocate(mConnectionId, vecParams, &allocHandle, &buffer[i]);
    ASSERT_TRUE(status == ResultStatus::OK);
    if (allocHandle) {
      native_handle_close(allocHandle);
      native_handle_delete(allocHandle);
    }
  }
  for (int i = 0; i < kNumAllocationTest; ++i) {
    for (int j = i + 1; j < kNumAllocationTest; ++j) {
      ASSERT_TRUE(buffer[i]->mId != buffer[j]->mId);
    }
  }
  EXPECT_TRUE(kNumAllocationTest > 1);
}

// Buffer recycle test.
// Check whether de-allocated buffers are recycled.
TEST_F(BufferpoolSingleTest, RecycleBuffer) {
  ResultStatus status;
  std::vector<uint8_t> vecParams;
  getTestAllocatorParams(&vecParams);

  BufferId bid[kNumRecycleTest];
  for (int i = 0; i < kNumRecycleTest; ++i) {
    std::shared_ptr<BufferPoolData> buffer;
    native_handle_t *allocHandle = nullptr;
    status = mManager->allocate(mConnectionId, vecParams, &allocHandle, &buffer);
    ASSERT_TRUE(status == ResultStatus::OK);
    bid[i] = buffer->mId;
    if (allocHandle) {
      native_handle_close(allocHandle);
      native_handle_delete(allocHandle);
    }
  }
  for (int i = 1; i < kNumRecycleTest; ++i) {
    ASSERT_TRUE(bid[i - 1] == bid[i]);
  }
  EXPECT_TRUE(kNumRecycleTest > 1);
}

// Buffer transfer test.
// Check whether buffer is transferred to another client successfully.
TEST_F(BufferpoolSingleTest, TransferBuffer) {
  ResultStatus status;
  std::vector<uint8_t> vecParams;
  getTestAllocatorParams(&vecParams);
  std::shared_ptr<BufferPoolData> sbuffer, rbuffer;
  native_handle_t *allocHandle = nullptr;
  native_handle_t *recvHandle = nullptr;

  TransactionId transactionId;
  int64_t postUs;

  status = mManager->allocate(mConnectionId, vecParams, &allocHandle, &sbuffer);
  ASSERT_TRUE(status == ResultStatus::OK);
  ASSERT_TRUE(TestBufferPoolAllocator::Fill(allocHandle, 0x77));
  status = mManager->postSend(mReceiverId, sbuffer, &transactionId, &postUs);
  ASSERT_TRUE(status == ResultStatus::OK);
  status = mManager->receive(mReceiverId, transactionId, sbuffer->mId, postUs,
                             &recvHandle, &rbuffer);
  EXPECT_TRUE(status == ResultStatus::OK);
  ASSERT_TRUE(TestBufferPoolAllocator::Verify(recvHandle, 0x77));

  if (allocHandle) {
    native_handle_close(allocHandle);
    native_handle_delete(allocHandle);
  }
  if (recvHandle) {
    native_handle_close(recvHandle);
    native_handle_delete(recvHandle);
  }
}

class BufferpoolValidityTest : public ::testing::Test {
 public:
  virtual void SetUp() override {
    mAllocator = std::make_shared<TestBufferPoolAllocator>();
    ASSERT_TRUE((bool)mAllocator);
    mAccessor = new Accessor(mAllocator);
    ASSERT_NE(mAccessor, nullptr);

    mAccessor->connect(nullptr, [this](
            ResultStatus status,
            const sp<IConnection>& connection,
            ConnectionId connectionId,
            uint32_t /* msgId */,
            const BufferStatusQueue::Descriptor& toFmqDesc,
            const BufferInvalidationQueue::Descriptor& /* fromFmqDesc */) {
      ASSERT_EQ(status, ResultStatus::OK);
      mConnection1 = connection;
      mConnectionId1 = connectionId;
      mQueue1 = std::make_unique<BufferStatusQueue>(toFmqDesc);
    });
    ASSERT_TRUE(mConnection1 && mQueue1 && mQueue1->isValid());

    mAccessor->connect(nullptr, [this](
            ResultStatus status,
            const sp<IConnection>& connection,
            ConnectionId connectionId,
            uint32_t /* msgId */,
            const BufferStatusQueue::Descriptor& toFmqDesc,
            const BufferInvalidationQueue::Descriptor& /* fromFmqDesc */) {
      ASSERT_EQ(status, ResultStatus::OK);
      mConnection2 = connection;
      mConnectionId2 = connectionId;
      mQueue2 = std::make_unique<BufferStatusQueue>(toFmqDesc);
    });
    ASSERT_TRUE(mConnection2 && mQueue2 && mQueue2->isValid());
  }

  virtual void TearDown() override {
    if (mConnection1) {
      mConnection1 = nullptr;
    }
    if (mConnection2) {
      mConnection2 = nullptr;
    }
    if (mAccessor) {
      mAccessor->close(mConnectionId1);
      mAccessor->close(mConnectionId2);
    }
  }

 protected:
  std::shared_ptr<BufferPoolAllocator> mAllocator;
  sp<Accessor> mAccessor;
  sp<IConnection> mConnection1;
  sp<IConnection> mConnection2;
  ConnectionId mConnectionId1;
  ConnectionId mConnectionId2;
  std::unique_ptr<BufferStatusQueue> mQueue1;
  std::unique_ptr<BufferStatusQueue> mQueue2;
};

// Release non-existent bufferId
TEST_F(BufferpoolValidityTest, ReleaseInvalidBufferId) {
  BufferStatusMessage msg;
  msg.transactionId = 0;
  msg.bufferId = 0xdeadbeef;
  msg.newStatus = BufferStatus::NOT_USED;
  msg.connectionId = mConnectionId1;
  msg.targetConnectionId = 0;
  msg.timestampUs = 0;
  ASSERT_TRUE(mQueue1->write(&msg, 1));
  mAccessor->cleanUp(false);

  // Verify bufferpool still functions normally
  std::vector<uint8_t> vecParams;
  getTestAllocatorParams(&vecParams);
  BufferId bufferId = 0;
  const native_handle_t *handle = nullptr;
  ASSERT_EQ(mAccessor->allocate(mConnectionId1, vecParams, &bufferId, &handle), ResultStatus::OK);
  ASSERT_NE(handle, nullptr);
}

// TransferFrom with unregistered transaction and invalid bufferId
TEST_F(BufferpoolValidityTest, TransferFromInvalidBuffer_Unregistered) {
  BufferStatusMessage msg;
  msg.transactionId = 0x12345678;
  msg.bufferId = 0xdeadbeef;
  msg.newStatus = BufferStatus::TRANSFER_FROM;
  msg.connectionId = mConnectionId1;
  msg.targetConnectionId = 0;
  msg.timestampUs = 0;
  ASSERT_TRUE(mQueue1->write(&msg, 1));
  mAccessor->cleanUp(false);
}

// TransferFrom with registered transaction but mismatched bufferId
TEST_F(BufferpoolValidityTest, TransferFromMismatchedBuffer_Registered) {
  std::vector<uint8_t> vecParams;
  getTestAllocatorParams(&vecParams);
  BufferId bufferId = 0;
  const native_handle_t *handle = nullptr;
  ASSERT_EQ(mAccessor->allocate(mConnectionId1, vecParams, &bufferId, &handle), ResultStatus::OK);

  // Send TRANSFER_TO for valid buffer from Connection 1 targeting Connection 2
  BufferStatusMessage toMsg;
  toMsg.transactionId = 0x23456789;
  toMsg.bufferId = bufferId;
  toMsg.newStatus = BufferStatus::TRANSFER_TO;
  toMsg.connectionId = mConnectionId1;
  toMsg.targetConnectionId = mConnectionId2;
  toMsg.timestampUs = 0;
  ASSERT_TRUE(mQueue1->write(&toMsg, 1));
  mAccessor->cleanUp(false);

  // Post TRANSFER_FROM with mismatched bufferId from Connection 2
  BufferStatusMessage fromMsg;
  fromMsg.transactionId = 0x23456789;
  fromMsg.bufferId = bufferId + 1;
  fromMsg.newStatus = BufferStatus::TRANSFER_FROM;
  fromMsg.connectionId = mConnectionId2;
  fromMsg.targetConnectionId = 0;
  fromMsg.timestampUs = 0;
  ASSERT_TRUE(mQueue2->write(&fromMsg, 1));
  mAccessor->cleanUp(false);
}

// TransferResult with registered transaction but mismatched bufferId
TEST_F(BufferpoolValidityTest, TransferResultMismatchedBuffer) {
  std::vector<uint8_t> vecParams;
  getTestAllocatorParams(&vecParams);
  BufferId bufferId = 0;
  const native_handle_t *handle = nullptr;
  ASSERT_EQ(mAccessor->allocate(mConnectionId1, vecParams, &bufferId, &handle), ResultStatus::OK);

  // Send TRANSFER_TO for valid buffer from Connection 1 targeting Connection 2
  BufferStatusMessage toMsg;
  toMsg.transactionId = 0x3456789a;
  toMsg.bufferId = bufferId;
  toMsg.newStatus = BufferStatus::TRANSFER_TO;
  toMsg.connectionId = mConnectionId1;
  toMsg.targetConnectionId = mConnectionId2;
  toMsg.timestampUs = 0;
  ASSERT_TRUE(mQueue1->write(&toMsg, 1));
  mAccessor->cleanUp(false);

  // Post TRANSFER_OK with mismatched bufferId from Connection 2
  BufferStatusMessage okMsg;
  okMsg.transactionId = 0x3456789a;
  okMsg.bufferId = bufferId + 1;
  okMsg.newStatus = BufferStatus::TRANSFER_OK;
  okMsg.connectionId = mConnectionId2;
  okMsg.targetConnectionId = 0;
  okMsg.timestampUs = 0;
  ASSERT_TRUE(mQueue2->write(&okMsg, 1));
  mAccessor->cleanUp(false);
}

// TransferResult with evicted buffer
TEST_F(BufferpoolValidityTest, TransferResultEvictedBuffer) {
  std::vector<uint8_t> vecParams;
  getTestAllocatorParams(&vecParams);
  BufferId bufferId = 0;
  const native_handle_t *handle = nullptr;
  ASSERT_EQ(mAccessor->allocate(mConnectionId1, vecParams, &bufferId, &handle), ResultStatus::OK);

  // Send TRANSFER_FROM with valid bufferId to register transaction in mPendingTransactions
  BufferStatusMessage fromMsg;
  fromMsg.transactionId = 0x456789ab;
  fromMsg.bufferId = bufferId;
  fromMsg.newStatus = BufferStatus::TRANSFER_FROM;
  fromMsg.connectionId = mConnectionId1;
  fromMsg.targetConnectionId = 0;
  fromMsg.timestampUs = 0;
  ASSERT_TRUE(mQueue1->write(&fromMsg, 1));
  mAccessor->cleanUp(false);

  // Evict/flush buffer so it no longer exists in mBuffers
  mAccessor->flush();

  // Send TRANSFER_OK for the evicted buffer
  BufferStatusMessage okMsg;
  okMsg.transactionId = 0x456789ab;
  okMsg.bufferId = bufferId;
  okMsg.newStatus = BufferStatus::TRANSFER_OK;
  okMsg.connectionId = mConnectionId1;
  okMsg.targetConnectionId = 0;
  okMsg.timestampUs = 0;
  ASSERT_TRUE(mQueue1->write(&okMsg, 1));
  mAccessor->cleanUp(false);
}

// Close with pending transactions
TEST_F(BufferpoolValidityTest, CloseWithUnfinishedTransactions) {
  std::vector<uint8_t> vecParams;
  getTestAllocatorParams(&vecParams);
  BufferId bufferId = 0;
  const native_handle_t *handle = nullptr;
  ASSERT_EQ(mAccessor->allocate(mConnectionId1, vecParams, &bufferId, &handle), ResultStatus::OK);

  BufferStatusMessage toMsg;
  toMsg.transactionId = 0x56789abc;
  toMsg.bufferId = bufferId;
  toMsg.newStatus = BufferStatus::TRANSFER_TO;
  toMsg.connectionId = mConnectionId1;
  toMsg.targetConnectionId = mConnectionId2;
  toMsg.timestampUs = 0;
  ASSERT_TRUE(mQueue1->write(&toMsg, 1));
  mAccessor->cleanUp(false);

  // Close connections with pending transactions and using connections
  ASSERT_EQ(mAccessor->close(mConnectionId1), ResultStatus::OK);
  ASSERT_EQ(mAccessor->close(mConnectionId2), ResultStatus::OK);
}

}  // anonymous namespace

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  int status = RUN_ALL_TESTS();
  LOG(INFO) << "Test result = " << status;
  return status;
}
