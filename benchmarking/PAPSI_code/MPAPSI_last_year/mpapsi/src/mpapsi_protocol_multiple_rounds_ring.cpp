#include "mpapsi_protocol_multiple_rounds.hpp"
#include <chrono>
#include <string>
#include <random>
#include <mcl/bn.hpp>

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

// H2: G1 -> G1
G1 h2(const G1& element) {
    G1 h;
    string s = element.serializeToHexStr();
    hashAndMapToG1(h, s.c_str(), s.size());
    return h;
}

Fr server_blinding(const vector<long>& server_set, vector<G1>& blind_xs) {
    Fr r;
    r.setHashOf(random_string(32)); 
    
    Fr inv_r;
    Fr::inv(inv_r, r);
    blind_xs.resize(server_set.size());

    // Server blinds its elements with r
    #pragma omp parallel for
    for (size_t i = 0; i < server_set.size(); i++) {
        G1 h1_x = hash_to_G1(server_set[i]);
        G1::mul(blind_xs[i], h1_x, r); // H1(x)^r
    }
    return r;
}

unordered_set<int> judge_challenge(const vector<long>& server_set, int p_fraction) {
    unordered_set<int> I;
    for (size_t i = 0; i < server_set.size(); i++) {
        if (rand() % 100 < p_fraction) {
            I.insert(i);
        }
    }
    return I;
}

pair<Fr, Fr> generate_eea_proof(const vector<long>& server_set, Fr r, const unordered_set<int>& I, vector<G1>& tis) {
    Fr random_eea;
    random_eea.setHashOf(random_string(32));
    int c_eea = 0;
    
    #pragma omp parallel for
    for (size_t i = 0; i < server_set.size(); i++) {
        if (I.count(i)) {
            G1 h1_x = hash_to_G1(server_set[i]); // H1(x)
            G1::mul(tis[i], h1_x, random_eea); // t_i = H1(x)^z
        }
    }

    hash<string> std_hash;
    for (size_t i = 0; i < server_set.size(); i++) {
        string long_str = tis[i].serializeToHexStr() + to_string(server_set[i]); // H1(x)^z + x
        c_eea = std_hash(long_str + to_string(c_eea)); // c = H(t_i, x_i)
    }

    Fr c_tmp = c_eea; // c = H(t_i, x_i)
    Fr s_eea = random_eea + c_tmp * r; // s = z + c * r
    return make_pair(c_tmp, s_eea);
}

void verify_eea_proof(const vector<long>& server_set, 
                      const unordered_set<int>& I, 
                      pair<Fr, Fr> eea_proof, 
                      const vector<G1>& blind_xs,
                      const vector<G1>& tis) {
    #pragma omp parallel for
    for (size_t i = 0; i < server_set.size(); i++) {
        if (I.count(i)) {
            G1 h1_x = hash_to_G1(server_set[i]); // H1(x)
            Fr c_tmp = eea_proof.first;
            Fr s_eea = eea_proof.second;

            G1 right; 
            G1::mul(right, h1_x, s_eea); // H1(x)^s

            G1 check;
            G1::mul(check, blind_xs[i], c_tmp); // H1(x)^{c*r}
            G1 left = tis[i] + check; // t_i + H1(x)^{c*r}
            
            if (left.serializeToHexStr() != right.serializeToHexStr()) {
                #pragma omp critical
                {
                    cout << "Judge: EEA Verification fails for item " << i << "\n";
                }
            }
        }
    }
}

vector<G1> judge_sign(const vector<G1>& blind_xs, const Fr& judge_sk) {
    vector<G1> signatures(blind_xs.size());
    #pragma omp parallel for
    for (size_t i = 0; i < blind_xs.size(); i++) {
        G1 h2_blind = h2(blind_xs[i]); // H2(H1(x)^r)
        G1 sign;
        G1::mul(sign, h2_blind, judge_sk); // sigma = H2(H1(x)^r)^{sk}
        signatures[i] = sign;
    }
    return signatures;
}

Fr oprf_request(const vector<long>& client_set, vector<G1>& oprf_requests) {
    Fr t;
    t.setHashOf(random_string(32));
    oprf_requests.resize(client_set.size());
    #pragma omp parallel for
    for (size_t i = 0; i < client_set.size(); i++) {
        G1 h1_x = hash_to_G1(client_set[i]);
        oprf_requests[i] = h1_x; // H1(x)
        G1::mul(oprf_requests[i], oprf_requests[i], t); // H1(x)^t
    }
    return t;
}

void oprf_eval(const vector<G1>& oprf_requests, const Fr& server_r, vector<G1>& oprf_evals) {
    oprf_evals.resize(oprf_requests.size());
    #pragma omp parallel for
    for (size_t i = 0; i < oprf_requests.size(); i++) {
        G1::mul(oprf_evals[i], oprf_requests[i], server_r); // H1(x)^{t*r}
    }
}

void oprf_recover(const vector<G1>& oprf_evals, const Fr& t, vector<G1>& oprf_recovered) {
    Fr inv_t;
    Fr::inv(inv_t, t);
    oprf_recovered.resize(oprf_evals.size());
    #pragma omp parallel for
    for (size_t i = 0; i < oprf_evals.size(); i++) {
        G1::mul(oprf_recovered[i], oprf_evals[i], inv_t); // H1(x)^r
    }
}

GarbledBloomFilter compute_gbf(const vector<long>& set, 
                                     const vector<G1>& oprf_elements, // H1(x)^r
                                     const BloomFilterParams& bf_params, 
                                     const Fr& s_i,
                                     const G2& pk) {
    vector<GT> targets(set.size());
    #pragma omp parallel for
    for (size_t i = 0; i < set.size(); i++) {
        G1 h2_oprf = h2(oprf_elements[i]); // H2(H1(x)^r)
        
        G1 h2_oprf_si;
        G1::mul(h2_oprf_si, h2_oprf, s_i); 
        
        GT target;
        pairing(target, h2_oprf_si, pk); // e(H2(H1(x)^r)^{s_i}, pk)
        targets[i] = target;
    }

    GarbledBloomFilter gbf(bf_params);
    if (!gbf.insert_set(set, targets)) 
        throw std::runtime_error("Aborted the protocol due to a false positive in the GBF construction.");
    return gbf;
}

std::vector<long> intersect(const std::vector<long>& server_set,
                            const std::vector<G1>& judge_signatures,
                            const G2& S_agg,
                            const std::vector<GT>& aggregated_gbf, 
                            const BloomFilterParams& bf_params) {
    std::vector<char> is_match(server_set.size(), false);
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
    int p_fraction, 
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
    // Server blinds its set 
    auto server_blind_start = high_resolution_clock::now();
    vector<G1> blind_xs;
    Fr r = server_blinding(server_set, blind_xs);
    auto server_blind_stop = high_resolution_clock::now();
    *server_authorize += duration<double, std::milli>(server_blind_stop - server_blind_start).count();

    // Server sends blinded set to judge
    *server_sent_authorize += get_element_size(blind_xs[0]) * blind_xs.size(); 
    *judge_received += get_element_size(blind_xs[0]) * blind_xs.size(); 

    // Judge creates a challenge subset of the blinded set
    auto judge_challenge_start = high_resolution_clock::now();
    unordered_set<int> challenge_indices = judge_challenge(server_set, p_fraction);
    auto judge_challenge_stop = high_resolution_clock::now();
    *judge += duration<double, std::milli>(judge_challenge_stop - judge_challenge_start).count();

    // Judge sends the challenge to the server (indices of the challenged items)
    *judge_sent += challenge_indices.size() * sizeof(int);
    *server_received_authorize += challenge_indices.size() * sizeof(int);

    //Server generates EEA proof for the challenged items
    vector<G1> tis(server_set.size());
    auto server_eea_start = high_resolution_clock::now();
    pair<Fr, Fr> eea_proof = generate_eea_proof(server_set, r, challenge_indices, tis);
    auto server_eea_stop = high_resolution_clock::now();
    *server_authorize += duration<double, std::milli>(server_eea_stop - server_eea_start).count();

    // Server sends EEA proof and elements to judge
    *server_sent_authorize += get_element_size(eea_proof.first) + get_element_size(eea_proof.second);
    *server_sent_authorize += challenge_indices.size() * sizeof(long);
    *judge_received += get_element_size(eea_proof.first) + get_element_size(eea_proof.second);
    *judge_received += challenge_indices.size() * sizeof(long);

    // Judge verifies EEA proof and computes signatures for the blinded set if the proof is valid
    auto judge_verify_and_sign_start = high_resolution_clock::now();
    vector<G1> judge_signatures;
    verify_eea_proof(server_set, challenge_indices, eea_proof, blind_xs, tis);
    judge_signatures = judge_sign(blind_xs, judge_sk);
    auto judge_verify_and_sign_stop = high_resolution_clock::now();
    *judge += duration<double, std::milli>(judge_verify_and_sign_stop - judge_verify_and_sign_start).count();

    // Judge sends signatures to server
    *judge_sent += get_element_size(judge_signatures[0]) * judge_signatures.size(); 
    *server_received_authorize += get_element_size(judge_signatures[0]) * judge_signatures.size(); 


    // Intersect Phase
    // OPRF with the server to get H1(x)^r for each client element
    vector<vector<G1>> clients_blinded_oprf_elements;
    vector<long> all_oprf_requests_times;
    vector<long> all_oprf_evals_times;
    vector<long> all_oprf_recovers_times;
    vector<size_t> all_oprf_request_sent_bytes;
    vector<size_t> all_oprf_eval_sent_bytes;
    for(const auto& client_set : client_sets) {
        // Each client prepares the OPRF request (its blinded elements)
        auto oprf_request_start = high_resolution_clock::now();
        vector<G1> oprf_requests;
        Fr t = oprf_request(client_set, oprf_requests);
        auto oprf_request_stop = high_resolution_clock::now();
        all_oprf_requests_times.push_back(duration<double, std::milli>(oprf_request_stop - oprf_request_start).count());

        // Each client sends OPRF request to server
        size_t oprf_request_bytes = oprf_requests.size() * get_element_size(oprf_requests[0]);
        all_oprf_request_sent_bytes.push_back(oprf_request_bytes);

        // Server blinds the client's OPRF request with r and sends it back
        auto oprf_eval_start = high_resolution_clock::now();
        vector<G1> oprf_evals;
        oprf_eval(oprf_requests, r, oprf_evals);
        auto oprf_eval_stop = high_resolution_clock::now();
        all_oprf_evals_times.push_back(duration<double, std::milli>(oprf_eval_stop - oprf_eval_start).count());

        // Server sends OPRF evaluations back to client
        size_t oprf_eval_bytes = oprf_evals.size() * get_element_size(oprf_evals[0]);
        all_oprf_eval_sent_bytes.push_back(oprf_eval_bytes);

        // Client recovers H1(x)^r
        auto oprf_recover_start = high_resolution_clock::now();
        vector<G1> oprf_recovered;
        oprf_recover(oprf_evals, t, oprf_recovered);
        clients_blinded_oprf_elements.push_back(oprf_recovered);
        auto oprf_recover_stop = high_resolution_clock::now();
        all_oprf_recovers_times.push_back(duration<double, std::milli>(oprf_recover_stop - oprf_recover_start).count());
    }
    *client_online += accumulate(all_oprf_requests_times.begin(), all_oprf_requests_times.end(), 0.0) / n_clients;
    *leader_client += accumulate(all_oprf_requests_times.begin(), all_oprf_requests_times.end(), 0.0) / n_clients;
    
    *server_intersect += accumulate(all_oprf_evals_times.begin(), all_oprf_evals_times.end(), 0.0);
    
    *client_online += accumulate(all_oprf_recovers_times.begin(), all_oprf_recovers_times.end(), 0.0) / n_clients;
    *leader_client += accumulate(all_oprf_recovers_times.begin(), all_oprf_recovers_times.end(), 0.0) / n_clients;

    *client_sent += accumulate(all_oprf_request_sent_bytes.begin(), all_oprf_request_sent_bytes.end(), 0) / n_clients;
    *leader_client_sent += accumulate(all_oprf_request_sent_bytes.begin(), all_oprf_request_sent_bytes.end(), 0) / n_clients;
    *server_received_intersect += accumulate(all_oprf_request_sent_bytes.begin(), all_oprf_request_sent_bytes.end(), 0);
    
    *server_sent_intersect += accumulate(all_oprf_eval_sent_bytes.begin(), all_oprf_eval_sent_bytes.end(), 0);
    *client_received += accumulate(all_oprf_eval_sent_bytes.begin(), all_oprf_eval_sent_bytes.end(), 0) / n_clients;
    *leader_client_received += accumulate(all_oprf_eval_sent_bytes.begin(), all_oprf_eval_sent_bytes.end(), 0) / n_clients;

    G2 g2_gen; 
    mapToG2(g2_gen, 1);

    // Ring Topology: client 1 -> client 2 -> ... -> client n-1 -> server
    double total_client_online_time = 0.0;
    auto client_aggregation_times = std::vector<double>(n_clients, 0.0);
    std::vector<size_t> client_sent_bytes = std::vector<size_t>(n_clients, 0);
    std::vector<size_t> client_received_bytes = std::vector<size_t>(n_clients, 0);
    
    // Initialize aggregation with client 1's values
    auto first_client_comp_start = high_resolution_clock::now();
    Fr s_0; 
    s_0.setHashOf(random_string(32));
    G2 S_0; 
    G2::mul(S_0, g2_gen, s_0);
    GarbledBloomFilter first_gbf = compute_gbf(client_sets[0], clients_blinded_oprf_elements[0], bf_params, s_0, judge_pk);
    auto first_client_comp_stop = high_resolution_clock::now();
    total_client_online_time += duration<double, std::milli>(first_client_comp_stop - first_client_comp_start).count();

    auto first_client_start = high_resolution_clock::now();
    G2 S_agg = S_0;
    std::vector<GT> aggregated_gbf = first_gbf.bins;
    auto first_client_stop = high_resolution_clock::now();

    client_aggregation_times[0] = duration<double, std::milli>(first_client_stop - first_client_start).count();
    client_received_bytes[0] = 0; // first client receives nothing

    // Each client i (starting from 2) receives data and aggregates their data with what they receive
    for (int i = 1; i < n_clients; i++) {
        // Previous client sends to client i
        client_sent_bytes[i-1] = get_element_size(S_agg) + get_element_size(aggregated_gbf[0]) * aggregated_gbf.size();
        client_received_bytes[i] = client_sent_bytes[i-1];

        // Measure client i GBF & S generation
        auto client_start = high_resolution_clock::now();
        Fr s_i; 
        s_i.setHashOf(random_string(32));
        G2 S_i; 
        G2::mul(S_i, g2_gen, s_i);
        GarbledBloomFilter gbf_i = compute_gbf(client_sets[i], clients_blinded_oprf_elements[i], bf_params, s_i, judge_pk);
        auto client_stop = high_resolution_clock::now();
        total_client_online_time += duration<double, std::milli>(client_stop - client_start).count();

        // Measure client i aggregation
        auto agg_start = high_resolution_clock::now();
        G2::add(S_agg, S_agg, S_i);
        
        #pragma omp parallel for
        for (size_t v = 0; v < bf_params.bin_count; v++) {
            GT::mul(aggregated_gbf[v], aggregated_gbf[v], gbf_i.bins[v]);
        }
        auto agg_stop = high_resolution_clock::now();
        client_aggregation_times[i] = duration<double, std::milli>(agg_stop - agg_start).count();
    }
    *client_online += total_client_online_time / n_clients;
    // The final client sends the fully aggregated S and GBFs to the server
    client_sent_bytes[n_clients - 1] = get_element_size(S_agg) + get_element_size(aggregated_gbf[0]) * aggregated_gbf.size();

    *leader_client += client_aggregation_times[0]; // the first client is the "leader" (for benchmarking purposes)
    *leader_client_sent += client_sent_bytes[0];
    *leader_client_received += client_received_bytes[0];
    if (n_clients > 1) { // all clients except the first (the "leader") receive data
        *client_online += std::accumulate(client_aggregation_times.begin() + 1, client_aggregation_times.end(), 0) / (n_clients - 1);
        *client_sent += std::accumulate(client_sent_bytes.begin() + 1, client_sent_bytes.end(), 0) / (n_clients - 1);
        *client_received += std::accumulate(client_received_bytes.begin() + 1, client_received_bytes.end(), 0) / (n_clients - 1); 
    }
    *server_received_intersect += client_sent_bytes[n_clients - 1];

    // The server computes the intersection
    auto server_start = high_resolution_clock::now();
    std::vector<long> intersection = intersect(server_set, judge_signatures, S_agg, aggregated_gbf, bf_params);
    auto server_stop = high_resolution_clock::now();
    *server_intersect += duration<double, std::milli>(server_stop - server_start).count();

    return intersection;
}