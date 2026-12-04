#include <arpa/inet.h>
#include <fstream>
#include <sstream>
#include <random>
#include <algorithm>
#include <unordered_set>
#include <vector>
#ifndef GENERATE_SETS_HPP
#define GENERATE_SETS_HPP

long ip_to_long(const std::string& ip);

std::string long_to_ip(long ip);

std::vector<long> sample_set(long set_size, long domain_size);

std::vector<long> load_server_ips_from_csv(const std::string& filepath);

void generate_clients_and_server_sets(
    long n_clients,
    size_t set_size_clients,
    long set_size_server,
    long forced_intersection_size,
    std::vector<std::vector<long>>& client_sets,
    std::vector<long>& server_set
);

#endif