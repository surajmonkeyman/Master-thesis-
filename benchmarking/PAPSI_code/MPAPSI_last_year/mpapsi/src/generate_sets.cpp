#include "generate_sets.hpp"
#include <arpa/inet.h>
#include <fstream>
#include <sstream>
#include <random>
#include <algorithm>
#include <unordered_set>
#include <iostream>

const char* CSV_FILEPATH = "../datasets/daily_unique_ips_row_wise.csv";

long ip_to_long(const std::string& ip) {
    struct sockaddr_in sa;
    inet_pton(AF_INET, ip.c_str(), &(sa.sin_addr));
    return ntohl(sa.sin_addr.s_addr);
}

std::string long_to_ip(long ip) {
    struct in_addr ip_addr;
    ip_addr.s_addr = htonl(ip);
    return std::string(inet_ntoa(ip_addr));
}

// https://github.com/jellevos/bitset_mpsi/blob/master/main.cpp
std::vector<long> sample_set(long set_size, long domain_size) {
    std::default_random_engine generator(rand());
    std::uniform_int_distribution<long> distribution(0, domain_size-1);

    std::vector<long> set;
    set.reserve(set_size);

    while (set.size() < set_size) {
        long element = distribution(generator);
        bool duplicate = false;

        for (long other_element : set) {
            if (element == other_element) {
                duplicate = true;
                break;
            }
        }

        if (!duplicate) {
            set.push_back(element);
        }
    }

    return set;
}

std::vector<long> load_server_ips_from_csv(const std::string& filepath) {
    std::unordered_set<long> unique_ips;
    std::ifstream file(filepath);
    
    if (!file.is_open()) {
        std::cerr << "Error: Could not open " << filepath << std::endl;
        return {};
    }

    std::string line;
    // Read each day
    while (std::getline(file, line)) {
        size_t start = line.find("['");
        size_t end = line.find("']");
        
        if (start == std::string::npos || end == std::string::npos) continue;

        std::string ips_str = line.substr(start + 2, end - start - 2);
        std::stringstream ss(ips_str);
        std::string token;

        // Process every IP in the day
        while (std::getline(ss, token, ',')) {
            token.erase(std::remove(token.begin(), token.end(), '\''), token.end());
            token.erase(std::remove(token.begin(), token.end(), ' '), token.end());
            
            if (!token.empty()) {
                unique_ips.insert(ip_to_long(token));
            }
        }
    }
    
    std::vector<long> server_ips(unique_ips.begin(), unique_ips.end());
    std::sort(server_ips.begin(), server_ips.end());
    return server_ips;
}

void generate_clients_and_server_sets(
    long n_clients,
    size_t set_size_clients,
    long set_size_server,
    long forced_intersection_size,
    std::vector<std::vector<long>>& client_sets,
    std::vector<long>& server_set
) {
    static std::vector<long> malicious_ips;
    // Load the CSV if it's not already loaded
    if (malicious_ips.empty()) {
        malicious_ips = load_server_ips_from_csv("../datasets/daily_unique_ips_row_wise.csv");
        std::cout << "Loaded " << malicious_ips.size() << " unique malicious IPs total." << std::endl;
    }

    // Server's set
    long actual_server_size = std::min(set_size_server, (long)malicious_ips.size());
    server_set.clear();
    std::sample(malicious_ips.begin(), malicious_ips.end(), 
                std::back_inserter(server_set),
                actual_server_size, 
                std::mt19937{std::random_device{}()});
    std::sort(server_set.begin(), server_set.end());

    // Force intersection from the server set
    std::vector<long> intersection;
    std::sample(server_set.begin(), server_set.end(), std::back_inserter(intersection),
                forced_intersection_size, std::mt19937{std::random_device{}()});

    // Clients' sets
    long max_ipv4 = (1LL << 32) - 1; 
    client_sets.clear();
    
    std::mt19937 generator{std::random_device{}()};
    std::uniform_int_distribution<long> distribution(0, max_ipv4);
    
    for (long i = 0; i < n_clients; ++i) {
        std::unordered_set<long> unique_elements;
        unique_elements.reserve(set_size_clients);
        
        // Add forced intersection 
        for (long val : intersection)
            unique_elements.insert(val);
        
        // Generate random IPs until set_size_clients
        while (unique_elements.size() < set_size_clients) 
            unique_elements.insert(distribution(generator));
        
        std::vector<long> client_set(unique_elements.begin(), unique_elements.end());
        std::sort(client_set.begin(), client_set.end());
        
        client_sets.push_back(client_set);
    }
}