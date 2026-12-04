#include "mapsi_protocol.hpp"
#include <chrono>
#include <string>
#include <random>
#include <mcl/bn.hpp>
#include <omp.h> 

using namespace std;
using namespace mcl::bn;
static cybozu::RandomGenerator rg;

/*
    The code contains elements inspired from:
    https://github.com/markatou/Partial-APSI/blob/main/c_code/protocols/apsi.cpp
*/

template <typename T>
size_t get_element_size(const T& element) {
    char buffer[sizeof(T)]; 
    return element.serialize(buffer, sizeof(buffer)); 
}

// https://inversepalindrome.com/blog/how-to-create-a-random-string-in-cpp
string random_string(size_t length) {
    const string CHARACTERS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

    random_device random_device;
    mt19937 generator(random_device());
    uniform_int_distribution<> distribution(0, CHARACTERS.size() - 1);

    string random_string;
    for (size_t i = 0; i < length; ++i)
        random_string += CHARACTERS[distribution(generator)];
    return random_string;
}

G1 hash_to_G1(long element) {
    G1 h;
    std::string s = std::to_string(element) + "_ID_S";
    hashAndMapToG1(h, s.c_str(), s.size());
    return h;
}

GarbledBloomFilter compute_gbf(const std::vector<long>& set, 
                            const BloomFilterParams& bf_params, 
                            const Fr& s_i,
                            const G2& pk) {
    std::vector<GT> targets(set.size());
    
    #pragma omp parallel for
    for (size_t i = 0; i < set.size(); i++) {
        long x = set[i];
        G1 h1_x = hash_to_G1(x);
        
        G1 h1_x_si;
        G1::mul(h1_x_si, h1_x, s_i); 
        
        GT target;
        pairing(target, h1_x_si, pk); // e(H1(x)^{s_i}, pk)
        
        targets[i] = target;
    }

    GarbledBloomFilter gbf(bf_params);
    if (!gbf.insert_set(set, targets)) 
        throw std::runtime_error("Aborted the protocol due to a false positive in the GBF construction.");
    return gbf;
}

std::vector<GT> aggregate_gbfs(const std::vector<GarbledBloomFilter>& gbfs, 
                               int n_clients, 
                               const BloomFilterParams& bf_params) {
    std::vector<GT> aggregated_gbf(bf_params.bin_count);
    
    #pragma omp parallel for
    for (size_t v = 0; v < bf_params.bin_count; v++) {
        aggregated_gbf[v].clear(); // set to 0
        GT::add(aggregated_gbf[v], aggregated_gbf[v], 1); // set to 1
        for (int i = 0; i < n_clients; i++) {
            GT::mul(aggregated_gbf[v], aggregated_gbf[v], gbfs[i].bins[v]);
        }
    }
    return aggregated_gbf;
}

std::vector<G1> authorize(const std::vector<long>& server_set, const Fr& judge_sk) {
    std::vector<G1> judge_signatures(server_set.size()); 
    
    #pragma omp parallel for
    for (size_t i = 0; i < server_set.size(); i++) {
        long x = server_set[i];
        G1 h1_x = hash_to_G1(x);
        G1 sigma;
        G1::mul(sigma, h1_x, judge_sk); // \sigma = H1(x||ID_S)^{sk}
        judge_signatures[i] = sigma; 
    }
    return judge_signatures;
}

std::vector<long> intersect(const std::vector<long>& server_set,
                            const std::vector<G1>& judge_signatures,
                            const G2& S_agg,
                            const std::vector<GT>& aggregated_gbf, 
                            const BloomFilterParams& bf_params) {
    std::vector<char> is_match(server_set.size(), 0); 
    #pragma omp parallel for
    for (size_t j = 0; j < server_set.size(); j++) {
        // \hat{x}_j = e(\sigma_j, S_{agg})
        GT expected_target;
        pairing(expected_target, judge_signatures[j], S_agg);

        // \hat{y}_j = \prod GBF_{agg}[h_u(x)]
        GT actual_target;
        actual_target.clear(); 
        GT::add(actual_target, actual_target, 1); // init to 1
        
        std::unordered_set<size_t> visited_bins;
        for (uint64_t seed : bf_params.seeds) {
            size_t v = hash_element(server_set[j], seed) % bf_params.bin_count;
            if(visited_bins.count(v) > 0) 
                continue;
            visited_bins.insert(v);
            
            GT::mul(actual_target, actual_target, aggregated_gbf[v]);
        }

        if (expected_target == actual_target) 
            is_match[j] = 1;
    }
    std::vector<long> intersection;
    for (size_t j = 0; j < server_set.size(); j++) 
        if (is_match[j] == 1) 
            intersection.push_back(server_set[j]);
    return intersection;
}

std::vector<long> multiparty_psi(
    const std::vector<std::vector<long>>& client_sets,
    const std::vector<long>& server_set,
    BloomFilterParams& bf_params,
    const mcl::bn::G2& judge_pk,  
    const mcl::bn::Fr& judge_sk,  
    double* client_offline,
    double* client_online,
    double* leader_client,
    double* server_authorize,
    double* server_intersect,
    double* judge,
    size_t* judge_sent,
    size_t* judge_received,
    size_t* leader_client_sent,
    size_t* leader_client_received,
    size_t* client_sent,
    size_t* client_received,
    size_t* server_sent_authorize,
    size_t* server_received_authorize,
    size_t* server_sent_intersect,
    size_t* server_received_intersect
) {
    using namespace std::chrono;
    int n_clients = client_sets.size();

    // Authorization Phase
    // Server sends its set to the judge
    *server_sent_authorize += server_set.size() * sizeof(long);
    *judge_received += server_set.size() * sizeof(long);

    // Judge computes signatures (if they approve the set)
    auto judge_start = high_resolution_clock::now();
    std::vector<G1> judge_signatures = authorize(server_set, judge_sk);
    auto judge_stop = high_resolution_clock::now();
    *judge += duration<double, std::milli>(judge_stop - judge_start).count();

    // Judge sends signatures back to server
    size_t sig_bytes = judge_signatures.size() * get_element_size(judge_signatures[0]);
    *judge_sent += sig_bytes; 
    *server_received_authorize += sig_bytes;

    // Intersect Phase
    // Offline Phase and online aggregation
    G2 g2_gen; 
    mapToG2(g2_gen, 1);

    // Leader client initializes aggregated GBF and S value
    auto leader_init_start = high_resolution_clock::now();
    G2 S_agg; 
    S_agg.clear(); 

    std::vector<GT> aggregated_gbf(bf_params.bin_count);
    #pragma omp parallel for
    for (size_t v = 0; v < bf_params.bin_count; v++) {
        aggregated_gbf[v].clear();
        GT::add(aggregated_gbf[v], aggregated_gbf[v], 1);
    }

    auto leader_init_stop = high_resolution_clock::now();
    double total_leader_aggregation_time = duration<double, std::milli>(leader_init_stop - leader_init_start).count();
    double total_client_offline_time = 0.0;

    // Each client samples S, computes its own GBF and sends them to the leader who then aggregates them.
    for (int i = 0; i < n_clients; i++) {
        // Offline phase
        auto client_offline_start = high_resolution_clock::now();
        
        // Sample S_i
        Fr s_i; 
        s_i.setHashOf(random_string(32));
        G2 S_i; 
        G2::mul(S_i, g2_gen, s_i);
        
        // Compute GBF
        GarbledBloomFilter gbf = compute_gbf(client_sets[i], bf_params, s_i, judge_pk);
        auto client_offline_stop = high_resolution_clock::now();
        total_client_offline_time += duration<double, std::milli>(client_offline_stop - client_offline_start).count();

        // Online phase
        // Leader aggregates the received S_i and GBFs
        auto leader_aggregation_start = high_resolution_clock::now();
        G2::add(S_agg, S_agg, S_i);

        #pragma omp parallel for
        for (size_t v = 0; v < bf_params.bin_count; v++) {
            GT::mul(aggregated_gbf[v], aggregated_gbf[v], gbf.bins[v]);
        }
        auto leader_aggregation_stop = high_resolution_clock::now();
        total_leader_aggregation_time += duration<double, std::milli>(leader_aggregation_stop - leader_aggregation_start).count();
    }
    *client_offline += total_client_offline_time / n_clients; 
    *leader_client += total_leader_aggregation_time;

    // Online Phase (Simulated communication metrics)
    size_t s_i_bytes = get_element_size(g2_gen);
    size_t gbf_bytes = get_element_size(aggregated_gbf[0]) * bf_params.bin_count;
    size_t total_gbf_and_s_values_bytes = (n_clients - 1) * (s_i_bytes + gbf_bytes);
    if (n_clients > 1) {
        *client_sent += (s_i_bytes + gbf_bytes);
        *leader_client_received += total_gbf_and_s_values_bytes;
    } 

    // The leader client sends the aggregated S and GBFs to the server
    size_t agg_gbf_bytes = get_element_size(aggregated_gbf[0]) * aggregated_gbf.size();
    *leader_client_sent += agg_gbf_bytes;
    *server_received_intersect += agg_gbf_bytes;

    size_t s_agg_bytes = get_element_size(S_agg);
    *leader_client_sent += s_agg_bytes;
    *server_received_intersect += s_agg_bytes;

    // The server computes the intersection
    auto server_start = high_resolution_clock::now();
    std::vector<long> intersection = intersect(server_set, judge_signatures, S_agg, aggregated_gbf, bf_params);
    auto server_stop = high_resolution_clock::now();
    *server_intersect += duration<double, std::milli>(server_stop - server_start).count(); 

    return intersection;
}