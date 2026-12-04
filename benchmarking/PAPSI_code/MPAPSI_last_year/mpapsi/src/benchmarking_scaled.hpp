#ifndef BENCHMARKING_SCALED_HPP
#define BENCHMARKING_SCALED_HPP

#include <vector>
#include <string>
#include "mpapsi_protocol.hpp"
#include "experiments.hpp"
#include "generate_sets.hpp"

void benchmark_scaled(
    long repetitions, 
    std::vector<long> parties_list, 
    long set_size_clients, 
    long set_size_server,
    int p_fraction,
    int false_positive_exponent = -30,
    const std::string& output_dir = "../data"
);

GT setup_pairings();
void setup_judge_keys(mcl::bn::G2& judge_pk, mcl::bn::Fr& judge_sk);

#endif
