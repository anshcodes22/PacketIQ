#include "live_capture.h"
#include <iostream>
#include <cstring>
#include <chrono>
#include <unordered_map>

#if defined(__linux__)
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/time.h>
#endif

namespace DPI {

LiveCapture::LiveCapture() = default;

LiveCapture::~LiveCapture() {
    close();
}

std::vector<NetworkInterfaceInfo> LiveCapture::getAvailableInterfaces() {
    std::vector<NetworkInterfaceInfo> result;
#if defined(__linux__)
    struct ifaddrs* ifaddr = nullptr;
    if (getifaddrs(&ifaddr) == -1) {
        return result;
    }

    std::unordered_map<std::string, NetworkInterfaceInfo> if_map;

    for (struct ifaddrs* ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name) continue;
        std::string name(ifa->ifa_name);

        if (if_map.find(name) == if_map.end()) {
            NetworkInterfaceInfo info;
            info.name = name;
            info.is_up = (ifa->ifa_flags & IFF_UP) != 0;
            info.is_loopback = (ifa->ifa_flags & IFF_LOOPBACK) != 0;
            if_map[name] = info;
        }

        if (ifa->ifa_addr) {
            if (ifa->ifa_addr->sa_family == AF_INET) {
                char ip_buf[INET_ADDRSTRLEN];
                auto* sa = reinterpret_cast<struct sockaddr_in*>(ifa->ifa_addr);
                inet_ntop(AF_INET, &(sa->sin_addr), ip_buf, INET_ADDRSTRLEN);
                if_map[name].ip_address = ip_buf;
            }
        }
    }

    freeifaddrs(ifaddr);

    // Get MAC address and MTU for each interface
    int dummy_sock = socket(AF_INET, SOCK_DGRAM, 0);
    for (auto& [name, info] : if_map) {
        if (dummy_sock >= 0) {
            struct ifreq ifr;
            std::memset(&ifr, 0, sizeof(ifr));
            std::strncpy(ifr.ifr_name, name.c_str(), IFNAMSIZ - 1);

            // MAC
            if (ioctl(dummy_sock, SIOCGIFHWADDR, &ifr) >= 0) {
                unsigned char* mac = reinterpret_cast<unsigned char*>(ifr.ifr_hwaddr.sa_data);
                char mac_str[18];
                snprintf(mac_str, sizeof(mac_str), "%02x:%02x:%02x:%02x:%02x:%02x",
                         mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
                info.mac_address = mac_str;
            }

            // MTU
            if (ioctl(dummy_sock, SIOCGIFMTU, &ifr) >= 0) {
                info.mtu = ifr.ifr_mtu;
            }
        }
        result.push_back(info);
    }
    if (dummy_sock >= 0) {
        ::close(dummy_sock);
    }
#endif
    return result;
}

bool LiveCapture::open(const std::string& interface_name) {
    close();
    interface_name_ = interface_name;
    last_error_.clear();

#if defined(__linux__)
    // Create AF_PACKET raw socket
    socket_fd_ = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (socket_fd_ < 0) {
        if (errno == EPERM || errno == EACCES) {
            last_error_ = "Permission denied: CAP_NET_RAW capability or root required to capture live packets on interface '" + interface_name + "'. Run with sudo or grant capability: sudo setcap cap_net_raw,cap_net_admin=eip <binary>";
        } else {
            last_error_ = "Failed to create raw socket: " + std::string(strerror(errno));
        }
        return false;
    }

    // Get interface index
    struct ifreq ifr;
    std::memset(&ifr, 0, sizeof(ifr));
    std::strncpy(ifr.ifr_name, interface_name.c_str(), IFNAMSIZ - 1);
    if (ioctl(socket_fd_, SIOCGIFINDEX, &ifr) < 0) {
        last_error_ = "Interface '" + interface_name + "' not found: " + std::string(strerror(errno));
        close();
        return false;
    }
    if_index_ = ifr.ifr_ifindex;

    // Bind to specific interface
    struct sockaddr_ll sll;
    std::memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = if_index_;
    sll.sll_protocol = htons(ETH_P_ALL);

    if (bind(socket_fd_, reinterpret_cast<struct sockaddr*>(&sll), sizeof(sll)) < 0) {
        last_error_ = "Failed to bind socket to interface '" + interface_name + "': " + std::string(strerror(errno));
        close();
        return false;
    }

    // Set promiscuous mode
    struct packet_mreq mr;
    std::memset(&mr, 0, sizeof(mr));
    mr.mr_ifindex = if_index_;
    mr.mr_type = PACKET_MR_PROMISC;
    if (setsockopt(socket_fd_, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof(mr)) < 0) {
        // Non-fatal warning if promisc fails on loopback or virtual
        std::cerr << "[LiveCapture Warning] Could not set promiscuous mode on " << interface_name << std::endl;
    }

    // Set non-blocking mode for poll-based reading
    int flags = fcntl(socket_fd_, F_GETFL, 0);
    fcntl(socket_fd_, F_SETFL, flags | O_NONBLOCK);

    is_running_ = true;
    return true;
#else
    last_error_ = "Live capture is only implemented for Linux AF_PACKET in this build";
    return false;
#endif
}

bool LiveCapture::readNextPacket(PacketAnalyzer::RawPacket& packet, int timeout_ms) {
    if (socket_fd_ < 0 || !is_running_) {
        return false;
    }

#if defined(__linux__)
    struct pollfd pfd;
    pfd.fd = socket_fd_;
    pfd.events = POLLIN;
    pfd.revents = 0;

    int ret = poll(&pfd, 1, timeout_ms);
    if (ret <= 0) {
        return false; // Timeout or signal
    }

    if (!(pfd.revents & POLLIN)) {
        return false;
    }

    packet.data.resize(65536);
    ssize_t bytes_read = recvfrom(socket_fd_, packet.data.data(), packet.data.size(), 0, nullptr, nullptr);
    if (bytes_read <= 0) {
        return false;
    }
    packet.data.resize(bytes_read);

    // Get timestamp
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    packet.header.ts_sec = static_cast<uint32_t>(ts.tv_sec);
    packet.header.ts_usec = static_cast<uint32_t>(ts.tv_nsec / 1000);
    packet.header.incl_len = static_cast<uint32_t>(bytes_read);
    packet.header.orig_len = static_cast<uint32_t>(bytes_read);

    total_received_++;
    return true;
#else
    (void)packet;
    (void)timeout_ms;
    return false;
#endif
}

bool LiveCapture::getCaptureStats(uint64_t& total_received, uint64_t& total_dropped) {
    if (socket_fd_ < 0) return false;

#if defined(__linux__)
    struct tpacket_stats stats;
    socklen_t len = sizeof(stats);
    if (getsockopt(socket_fd_, SOL_PACKET, PACKET_STATISTICS, &stats, &len) == 0) {
        total_dropped_ += stats.tp_drops;
        total_received = total_received_;
        total_dropped = total_dropped_;
        return true;
    }
#endif
    total_received = total_received_;
    total_dropped = total_dropped_;
    return true;
}

void LiveCapture::close() {
    is_running_ = false;
#if defined(__linux__)
    if (socket_fd_ >= 0) {
        // Drop promisc
        if (if_index_ >= 0) {
            struct packet_mreq mr;
            std::memset(&mr, 0, sizeof(mr));
            mr.mr_ifindex = if_index_;
            mr.mr_type = PACKET_MR_PROMISC;
            setsockopt(socket_fd_, SOL_PACKET, PACKET_DROP_MEMBERSHIP, &mr, sizeof(mr));
        }
        ::close(socket_fd_);
        socket_fd_ = -1;
    }
#endif
    if_index_ = -1;
}

} // namespace DPI
