#ifndef LIVE_CAPTURE_H
#define LIVE_CAPTURE_H

#include <string>
#include <vector>
#include <cstdint>
#include <atomic>
#include "pcap_reader.h" // for RawPacket, PcapPacketHeader

namespace DPI {

struct NetworkInterfaceInfo {
    std::string name;
    std::string ip_address;
    std::string mac_address;
    bool is_up = false;
    bool is_loopback = false;
    uint32_t mtu = 1500;
};

class LiveCapture {
public:
    LiveCapture();
    ~LiveCapture();

    // Enumerate all available network interfaces on host
    static std::vector<NetworkInterfaceInfo> getAvailableInterfaces();

    // Open interface for live capture (promiscuous mode)
    bool open(const std::string& interface_name);

    // Read next raw packet (blocking with timeout or non-blocking)
    bool readNextPacket(PacketAnalyzer::RawPacket& packet, int timeout_ms = 100);

    // Query OS kernel capture statistics (total received, total dropped)
    bool getCaptureStats(uint64_t& total_received, uint64_t& total_dropped);

    // Stop and close capture socket
    void close();

    bool isOpen() const { return socket_fd_ >= 0; }
    std::string getLastError() const { return last_error_; }
    const std::string& getInterfaceName() const { return interface_name_; }

private:
    int socket_fd_ = -1;
    int if_index_ = -1;
    std::string interface_name_;
    std::string last_error_;
    std::atomic<bool> is_running_{false};
    
    // Internal counters
    uint64_t total_received_ = 0;
    uint64_t total_dropped_ = 0;
};

} // namespace DPI

#endif // LIVE_CAPTURE_H
