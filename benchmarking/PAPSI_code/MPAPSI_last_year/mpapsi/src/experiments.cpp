#include "benchmarking.hpp" 
#include "generate_sets.hpp"
#include <iostream>
#include <chrono>
#include <cmath>
#include <algorithm>
#include <random>

void print_set(const std::string& name, const std::vector<long>& set) {
    std::cout << name << ": { ";
    for (size_t i = 0; i < set.size(); ++i) {
        std::cout << long_to_ip(set[i]) << (i < set.size() - 1 ? ", " : "");
    }
    std::cout << " }" << std::endl;
}

std::vector<long> compute_intersection_non_private(const std::vector<std::vector<long>>& client_sets, 
                                                     const std::vector<long>& server_set) {
    if (client_sets.empty()) 
        return {};

    std::vector<long> current_intersection = client_sets[0];
    std::sort(current_intersection.begin(), current_intersection.end());
    
    for (size_t i = 1; i < client_sets.size(); ++i) {
        std::vector<long> next_set = client_sets[i];
        std::sort(next_set.begin(), next_set.end());
        
        std::vector<long> temp;
        std::set_intersection(current_intersection.begin(), current_intersection.end(),
                              next_set.begin(), next_set.end(),
                              std::back_inserter(temp));
        current_intersection = temp;
    }

    std::vector<long> server_sorted = server_set;
    std::sort(server_sorted.begin(), server_sorted.end());
    
    std::vector<long> final_intersection;
    std::set_intersection(current_intersection.begin(), current_intersection.end(),
                          server_sorted.begin(), server_sorted.end(),
                          std::back_inserter(final_intersection));
    
    return final_intersection;
}

std::vector<long> run_experiment(const std::vector<std::vector<long>>& client_sets, 
                    const std::vector<long>& server_set,
                    int p_fraction) {

    size_t max_set_size = server_set.size();
    for(const auto& set : client_sets) {
        if(set.size() > max_set_size) 
            max_set_size = set.size();
    }

    // t = clients + 1 (server)
    int t = client_sets.size() + 1;
    GT base_gt = setup_pairings();
    BloomFilterParams global_params(max_set_size, -10, base_gt);
    mcl::bn::G2 judge_pk;
    mcl::bn::Fr judge_sk;
    setup_judge_keys(judge_pk, judge_sk);

    std::cout << "Params: " << "t=" << t
              << ", n=" << max_set_size 
              << ", m=" << global_params.bin_count 
              << ", k=" << global_params.seeds.size() << std::endl;

    double client_offline = 0.0, client_online = 0.0, leader_client = 0.0;
    double server_authorize = 0.0, server_intersect = 0.0;
    double judge = 0.0;
    size_t judge_sent = 0, judge_received = 0;
    size_t leader_client_sent = 0, leader_client_received = 0;
    size_t client_sent = 0, client_received = 0;
    size_t server_sent_authorize = 0, server_received_authorize = 0;
    size_t server_sent_intersect = 0, server_received_intersect = 0;

    std::vector<long> result = multiparty_psi(
        client_sets, 
        server_set, 
        global_params,
        judge_pk,
        judge_sk,
        p_fraction,
        &client_offline,
        &client_online,
        &leader_client,
        &server_authorize,
        &server_intersect,
        &judge,
        &judge_sent,
        &judge_received,
        &leader_client_sent,
        &leader_client_received,
        &client_sent,
        &client_received,
        &server_sent_authorize,
        &server_received_authorize,
        &server_sent_intersect,
        &server_received_intersect
    );
    std::cout << "Result: ";
    print_set("MPSI", result);

    std::cout << "Client offline time: " << client_offline << " ms";
    std::cout << ", Client online time: " << client_online << " ms";
    std::cout << ", Leader client time: " << leader_client << " ms" << std::endl;
    std::cout << "Server authorize time: " << server_authorize << " ms";
    std::cout << ", Server intersect time: " << server_intersect << " ms" << std::endl;
    std::cout << "Judge time: " << judge << " ms" << std::endl;
    std::cout << "Judge sent bytes: " << judge_sent;
    std::cout << ", Judge received bytes: " << judge_received << std::endl;
    std::cout << "Leader client sent bytes: " << leader_client_sent;
    std::cout << ", Leader client received bytes: " << leader_client_received << std::endl;
    std::cout << "Client sent bytes: " << client_sent;
    std::cout << ", Client received bytes: " << client_received << std::endl;
    std::cout << "Server sent authorize bytes: " << server_sent_authorize;
    std::cout << ", Server received authorize bytes: " << server_received_authorize << std::endl;
    std::cout << "Server sent intersect bytes: " << server_sent_intersect;
    std::cout << ", Server received intersect bytes: " << server_received_intersect << std::endl;
    std::cout << std::endl;
    
    return result;
}