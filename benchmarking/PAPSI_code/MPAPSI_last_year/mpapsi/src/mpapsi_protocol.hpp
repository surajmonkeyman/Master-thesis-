#ifndef MPAPSI_PROTOCOL_HPP
#define MPAPSI_PROTOCOL_HPP

#include <vector>
#include <NTL/ZZ.h>
#include "bloom_filter.hpp"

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
);

#endif // MPAPSI_PROTOCOL_HPP
