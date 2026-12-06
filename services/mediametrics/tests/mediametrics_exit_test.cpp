#include <chrono>
#include <iostream>
#include <memory>
#include <thread>
#include <media/MediaMetricsItem.h>

int main() {
    std::thread logThread([]() {
        while (true) {
            // Create and log an item. This transitively calls getService().
            std::unique_ptr<android::mediametrics::Item> item(
                android::mediametrics::Item::create("test.metric"));
            if (item != nullptr) {
                item->setInt32("value", 42);
                item->selfrecord();
            }
            std::this_thread::yield();
        }
    });
    logThread.detach(); // Let it run in background

    // Sleep for a short duration to ensure the logging thread has started
    // and is actively calling getService().
    std::this_thread::sleep_for(std::chrono::milliseconds(10));

    // Trigger exit. This will trigger static destructors while the logging
    // thread is still running.
    std::cout << "Exiting test process..." << std::endl;
    exit(0);
}
