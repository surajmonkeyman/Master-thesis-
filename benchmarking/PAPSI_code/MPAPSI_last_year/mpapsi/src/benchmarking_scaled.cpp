#include "benchmarking_scaled.hpp"
#include "generate_sets.hpp"
#include <algorithm>
#include <chrono>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <omp.h>
#include <random>
#include <unistd.h>

using namespace mcl::bn;

static double sample_mean_computation(const std::vector<long> &measurements) {
  double sum = 0;
  for (long measurement : measurements)
    sum += measurement;
  return sum / measurements.size();
}

static double
sample_mean_communication(const std::vector<size_t> &measurements) {
  double sum = 0;
  for (size_t measurement : measurements)
    sum += measurement;
  return sum / measurements.size();
}

static double sample_std_computation(const std::vector<long> &measurements,
                                     double mean) {
  if (measurements.size() <= 1)
    return 0.0;
  double sum = 0;
  for (long measurement : measurements)
    sum += std::pow(measurement - mean, 2);
  return std::sqrt(sum / (measurements.size() - 1.0));
}

static double sample_std_communication(const std::vector<size_t> &measurements,
                                       double mean) {
  if (measurements.size() <= 1)
    return 0.0;
  double sum = 0;
  for (size_t measurement : measurements)
    sum += std::pow(measurement - mean, 2);
  return std::sqrt(sum / (measurements.size() - 1.0));
}

GT setup_pairings() {
  initPairing();

  // generator in G2
  G2 g2_gen;
  mapToG2(g2_gen, 1);

  // deterministic point in G1
  G1 g1_gen;
  Fp t;
  t.setHashOf("mpsi_base_generator");
  mapToG1(g1_gen, t);

  GT base_gt;
  pairing(base_gt, g1_gen, g2_gen);
  return base_gt;
}

void setup_judge_keys(mcl::bn::G2 &judge_pk, mcl::bn::Fr &judge_sk) {
  judge_sk.setByCSPRNG();
  mcl::bn::G2 g2_gen;
  mapToG2(g2_gen, 1);
  mcl::bn::G2::mul(judge_pk, g2_gen, judge_sk);
}

struct BaseMeasurementMPAPSI {
  double client_offline = 0.0;
  double client_online = 0.0;
  double leader_client = 0.0;
  double server_authorize = 0.0;
  double server_intersect = 0.0;
  double judge = 0.0;
  size_t server_sent_authorize = 0;
  size_t server_received_authorize = 0;
  size_t server_sent_intersect = 0;
  size_t server_received_intersect = 0;
  size_t client_sent = 0;
  size_t client_received = 0;
  size_t leader_client_sent = 0;
  size_t leader_client_received = 0;
  size_t judge_sent = 0;
  size_t judge_received = 0;
  double single_agg_time = 0.0;
  double single_oprf_eval_time = 0.0;
  long fp_count = 0;
};

void benchmark_scaled(long repetitions,
                      std::vector<long> number_of_parties_list,
                      long set_size_clients, long set_size_server,
                      int p_fraction, int false_positive_exponent,
                      const std::string &output_dir) {
  long forced_intersection_size = set_size_clients / 4;

  std::filesystem::create_directory(output_dir);
  std::ofstream comp_csv(output_dir + "/computation.csv");
  comp_csv << "Parties,Client Offline,Client Online,Leader Client,Server "
              "Authorize,Server Intersect,Judge\n";
  std::ofstream comm_csv(output_dir + "/communication.csv");
  comm_csv
      << "Parties,Client Sent,Client Received,Leader Client Sent,Leader Client "
         "Received,Server Sent Authorize,Server Received Authorize,Server Sent "
         "Intersect,Server Received Intersect,Judge Sent,Judge Received\n";
  std::ofstream sim_csv(output_dir + "/simulation.csv");
  sim_csv << "Parties,LAN (2.5 GBps),125 MBps,25 MBps,6.25 MBps,625 KBps\n";
  std::ofstream fp_csv(output_dir + "/false_positives.csv");
  fp_csv << "Parties";
  for (int r = 1; r <= repetitions; ++r) {
    fp_csv << ",R" << r;
  }
  fp_csv << "\n";

  // Setup keys and params
  GT base_gt = setup_pairings();
  BloomFilterParams params(set_size_clients, false_positive_exponent, base_gt);
  mcl::bn::G2 judge_pk;
  mcl::bn::Fr judge_sk;
  setup_judge_keys(judge_pk, judge_sk);

  std::cout << "\n========================================================"
            << std::endl;
  std::cout << "Starting 2-Party Scaled Benchmark (" << repetitions
            << " repetitions)" << std::endl;
  std::cout << "Set size clients: " << set_size_clients
            << ", Set size server: " << set_size_server << std::endl;
  std::cout << "p_fraction: " << p_fraction << "%, Target abort prob: 2^("
            << false_positive_exponent << ")" << std::endl;
  std::cout << "Target party counts to project: ";
  for (size_t idx = 0; idx < number_of_parties_list.size(); ++idx) {
    std::cout << number_of_parties_list[idx]
              << (idx + 1 < number_of_parties_list.size() ? ", " : "");
  }
  std::cout << "\n========================================================"
            << std::endl;

  std::vector<BaseMeasurementMPAPSI> base_measurements;
  base_measurements.reserve(repetitions);

  for (int i = 0; i < repetitions; ++i) {
    std::cout << "\nRunning 2-party measurement " << (i + 1) << "/"
              << repetitions << " ... " << std::endl;

    std::vector<std::vector<long>> client_sets;
    std::vector<long> server_set;
    generate_clients_and_server_sets(1, // 1 client + 1 server = 2 parties
                                     set_size_clients, set_size_server,
                                     forced_intersection_size, client_sets,
                                     server_set);

    BaseMeasurementMPAPSI m;
    std::vector<long> result;
    try {
      result = multiparty_psi(
          client_sets, server_set, params, judge_pk, judge_sk, p_fraction,
          &m.client_offline, &m.client_online, &m.leader_client,
          &m.server_authorize, &m.server_intersect, &m.judge, &m.judge_sent,
          &m.judge_received, &m.leader_client_sent, &m.leader_client_received,
          &m.client_sent, &m.client_received, &m.server_sent_authorize,
          &m.server_received_authorize, &m.server_sent_intersect,
          &m.server_received_intersect);
    } catch (const std::exception &e) {
      std::cerr << "Intersection error in repetition " << i << ": " << e.what()
                << std::endl;
      continue;
    }

    std::vector<long> expected =
        compute_intersection_non_private(client_sets, server_set);

    std::cout << "Expected size: " << expected.size()
              << ", MPSI size: " << result.size();
    m.fp_count = result.size() - expected.size();

    std::sort(result.begin(), result.end());
    std::sort(expected.begin(), expected.end());
    if (result != expected) {
      std::vector<long> difference;
      std::set_difference(result.begin(), result.end(), expected.begin(),
                          expected.end(), std::back_inserter(difference));
      std::cout << "; " << m.fp_count << " False positives";
      print_set("", difference);
    } else {
      std::cout << std::endl;
    }

    m.single_agg_time = (m.leader_client > m.client_online)
                            ? (m.leader_client - m.client_online)
                            : 0.0;

#if defined(MPAPSI_MULTIPLE_ROUNDS) || defined(MPAPSI_MULTIPLE_ROUNDS_RING)
    {
      mcl::bn::G1 g1_tmp;
      mcl::bn::Fr r_tmp;
      r_tmp.setByCSPRNG();
      mapToG1(g1_tmp, 1);
      auto oprf_start = std::chrono::high_resolution_clock::now();
#pragma omp parallel for
      for (size_t k = 0; k < (size_t)set_size_clients; k++) {
        mcl::bn::G1 out;
        mcl::bn::G1::mul(out, g1_tmp, r_tmp);
      }
      auto oprf_stop = std::chrono::high_resolution_clock::now();
      m.single_oprf_eval_time =
          std::chrono::duration<double, std::milli>(oprf_stop - oprf_start)
              .count();
    }
#endif

    base_measurements.push_back(m);
  }

  std::cout
      << "\n>>> 2-Party execution completed. Now projecting results for all "
      << number_of_parties_list.size() << " party counts..." << std::endl;

  // Project results for every party count t in number_of_parties_list without
  // re-running!
  for (long t : number_of_parties_list) {
    std::cout << "\n--------------------------------------------------------"
              << std::endl;
    std::cout << "Results for " << t
              << " parties (projected from 2-party run):" << std::endl;
    std::cout << "--------------------------------------------------------"
              << std::endl;

    fp_csv << t;

    std::vector<long> client_offline_times;
    std::vector<long> client_online_times;
    std::vector<long> leader_client_times;
    std::vector<long> server_authorize_times;
    std::vector<long> server_intersect_times;
    std::vector<long> judge_times;
    std::vector<size_t> server_sent_authorize_bytes_all;
    std::vector<size_t> server_received_authorize_bytes_all;
    std::vector<size_t> server_sent_intersect_bytes_all;
    std::vector<size_t> server_received_intersect_bytes_all;
    std::vector<size_t> client_sent_bytes_all;
    std::vector<size_t> client_received_bytes_all;
    std::vector<size_t> leader_client_sent_bytes_all;
    std::vector<size_t> leader_client_received_bytes_all;
    std::vector<size_t> judge_sent_bytes_all;
    std::vector<size_t> judge_received_bytes_all;

    for (const auto &m : base_measurements) {
      fp_csv << "," << m.fp_count;

      double scaled_client_offline = m.client_offline;
      double scaled_server_authorize = m.server_authorize;
      double scaled_judge = m.judge;
      size_t scaled_server_sent_authorize = m.server_sent_authorize;
      size_t scaled_server_received_authorize = m.server_received_authorize;
      size_t scaled_judge_sent = m.judge_sent;
      size_t scaled_judge_received = m.judge_received;

      double scaled_client_online = 0.0;
      double scaled_leader_client = 0.0;
      double scaled_server_intersect = 0.0;
      size_t scaled_client_sent = 0;
      size_t scaled_client_received = 0;
      size_t scaled_leader_client_sent = 0;
      size_t scaled_leader_client_received = 0;
      size_t scaled_server_sent_intersect = 0;
      size_t scaled_server_received_intersect = 0;

#if defined(MPAPSI_MULTIPLE_ROUNDS) || defined(MPAPSI_MULTIPLE_ROUNDS_RING)
      // Multiple-rounds variant (uses OPRF between each client and server)
      size_t oprf_req_bytes = m.client_sent;
      size_t oprf_eval_bytes = m.client_received;
      size_t filter_bytes = (m.leader_client_sent > oprf_req_bytes)
                                ? (m.leader_client_sent - oprf_req_bytes)
                                : m.leader_client_sent;

      double base_server_intersect =
          (m.server_intersect > m.single_oprf_eval_time)
              ? (m.server_intersect - m.single_oprf_eval_time)
              : m.server_intersect;
      scaled_server_intersect =
          (t - 1) * m.single_oprf_eval_time + base_server_intersect;
      scaled_server_sent_intersect = (t - 1) * oprf_eval_bytes;
      scaled_server_received_intersect =
          (t - 1) * oprf_req_bytes + filter_bytes;

#if defined(MPAPSI_MULTIPLE_ROUNDS_RING)
      // Ring topology with multiple rounds
      scaled_client_online =
          m.client_online + ((t > 2) ? m.single_agg_time : 0.0);
      scaled_leader_client = m.client_online;
      scaled_client_sent =
          (t > 2) ? (oprf_req_bytes + filter_bytes) : oprf_req_bytes;
      scaled_client_received =
          (t > 2) ? (oprf_eval_bytes + filter_bytes) : oprf_eval_bytes;
      scaled_leader_client_sent = oprf_req_bytes + filter_bytes;
      scaled_leader_client_received = oprf_eval_bytes;
#else
      // Star topology with multiple rounds
      scaled_client_online = m.client_online;
      scaled_leader_client = m.client_online + (t - 1) * m.single_agg_time;
      scaled_client_sent =
          (t > 2) ? (oprf_req_bytes + filter_bytes) : oprf_req_bytes;
      scaled_client_received = oprf_eval_bytes;
      scaled_leader_client_sent = oprf_req_bytes + filter_bytes;
      scaled_leader_client_received =
          oprf_eval_bytes +
          ((t > 2) ? (t - 2) * (oprf_req_bytes + filter_bytes) : 0);
#endif

#else
      // Single-round variant (server sends r to all clients)
      size_t r_bytes = m.server_sent_intersect;
      size_t filter_bytes = m.leader_client_sent;

      scaled_server_intersect = m.server_intersect;
      scaled_server_sent_intersect = (t - 1) * r_bytes;
      scaled_server_received_intersect = filter_bytes;

#if defined(MPAPSI_SINGLE_ROUND_RING)
      // Ring topology with single round
      scaled_client_online =
          m.client_online + ((t > 2) ? m.single_agg_time : 0.0);
      scaled_leader_client = m.client_online;
      scaled_client_sent = (t > 2) ? filter_bytes : 0;
      scaled_client_received = (t > 2) ? (r_bytes + filter_bytes) : r_bytes;
      scaled_leader_client_sent = filter_bytes;
      scaled_leader_client_received = r_bytes;
#else
      // Star topology with single round
      scaled_client_online = m.client_online;
      scaled_leader_client = m.client_online + (t - 1) * m.single_agg_time;
      scaled_client_sent = (t > 2) ? filter_bytes : 0;
      scaled_client_received = r_bytes;
      scaled_leader_client_sent = filter_bytes;
      scaled_leader_client_received =
          r_bytes + ((t > 2) ? (t - 2) * filter_bytes : 0);
#endif

#endif

      client_offline_times.push_back(static_cast<long>(scaled_client_offline));
      client_online_times.push_back(static_cast<long>(scaled_client_online));
      leader_client_times.push_back(static_cast<long>(scaled_leader_client));
      server_authorize_times.push_back(
          static_cast<long>(scaled_server_authorize));
      server_intersect_times.push_back(
          static_cast<long>(scaled_server_intersect));
      judge_times.push_back(static_cast<long>(scaled_judge));
      server_sent_authorize_bytes_all.push_back(scaled_server_sent_authorize);
      server_received_authorize_bytes_all.push_back(
          scaled_server_received_authorize);
      server_sent_intersect_bytes_all.push_back(scaled_server_sent_intersect);
      server_received_intersect_bytes_all.push_back(
          scaled_server_received_intersect);
      client_sent_bytes_all.push_back(scaled_client_sent);
      client_received_bytes_all.push_back(scaled_client_received);
      leader_client_sent_bytes_all.push_back(scaled_leader_client_sent);
      leader_client_received_bytes_all.push_back(scaled_leader_client_received);
      judge_sent_bytes_all.push_back(scaled_judge_sent);
      judge_received_bytes_all.push_back(scaled_judge_received);
    }
    fp_csv << "\n";

    double mean_client_offline = sample_mean_computation(client_offline_times);
    double std_dev =
        sample_std_computation(client_offline_times, mean_client_offline);
    std::cout << "Client offline time (ms): mean " << std::fixed
              << mean_client_offline << ", std dev " << std_dev << std::endl;

    double mean_client_online = sample_mean_computation(client_online_times);
    std_dev = sample_std_computation(client_online_times, mean_client_online);
    std::cout << "Client online time (ms): mean " << std::fixed
              << mean_client_online << ", std dev " << std_dev << std::endl;

    double mean_leader_client = sample_mean_computation(leader_client_times);
    std_dev = sample_std_computation(leader_client_times, mean_leader_client);
    std::cout << "Leader client time (ms): mean " << std::fixed
              << mean_leader_client << ", std dev " << std_dev << std::endl;

    double mean_server_authorize =
        sample_mean_computation(server_authorize_times);
    std_dev =
        sample_std_computation(server_authorize_times, mean_server_authorize);
    std::cout << "Server authorize time (ms): mean " << std::fixed
              << mean_server_authorize << ", std dev " << std_dev << std::endl;

    double mean_server_intersect =
        sample_mean_computation(server_intersect_times);
    std_dev =
        sample_std_computation(server_intersect_times, mean_server_intersect);
    std::cout << "Server intersect time (ms): mean " << std::fixed
              << mean_server_intersect << ", std dev " << std_dev << std::endl;

    double mean_judge = sample_mean_computation(judge_times);
    std_dev = sample_std_computation(judge_times, mean_judge);
    std::cout << "Judge time (ms): mean " << std::fixed << mean_judge
              << ", std dev " << std_dev << std::endl;

    double mean_server_sent_authorize =
        sample_mean_communication(server_sent_authorize_bytes_all);
    std_dev = sample_std_communication(server_sent_authorize_bytes_all,
                                       mean_server_sent_authorize);
    std::cout << "Server sent authorize bytes: mean " << std::fixed
              << mean_server_sent_authorize << ", std dev " << std_dev
              << std::endl;

    double mean_server_received_authorize =
        sample_mean_communication(server_received_authorize_bytes_all);
    std_dev = sample_std_communication(server_received_authorize_bytes_all,
                                       mean_server_received_authorize);
    std::cout << "Server received authorize bytes: mean " << std::fixed
              << mean_server_received_authorize << ", std dev " << std_dev
              << std::endl;

    double mean_server_sent_intersect =
        sample_mean_communication(server_sent_intersect_bytes_all);
    std_dev = sample_std_communication(server_sent_intersect_bytes_all,
                                       mean_server_sent_intersect);
    std::cout << "Server sent intersect bytes: mean " << std::fixed
              << mean_server_sent_intersect << ", std dev " << std_dev
              << std::endl;

    double mean_server_received_intersect =
        sample_mean_communication(server_received_intersect_bytes_all);
    std_dev = sample_std_communication(server_received_intersect_bytes_all,
                                       mean_server_received_intersect);
    std::cout << "Server received intersect bytes: mean " << std::fixed
              << mean_server_received_intersect << ", std dev " << std_dev
              << std::endl;

    double mean_client_sent = sample_mean_communication(client_sent_bytes_all);
    std_dev = sample_std_communication(client_sent_bytes_all, mean_client_sent);
    std::cout << "Client sent bytes: mean " << std::fixed << mean_client_sent
              << ", std dev " << std_dev << std::endl;

    double mean_client_received =
        sample_mean_communication(client_received_bytes_all);
    std_dev = sample_std_communication(client_received_bytes_all,
                                       mean_client_received);
    std::cout << "Client received bytes: mean " << std::fixed
              << mean_client_received << ", std dev " << std_dev << std::endl;

    double mean_leader_client_sent =
        sample_mean_communication(leader_client_sent_bytes_all);
    std_dev = sample_std_communication(leader_client_sent_bytes_all,
                                       mean_leader_client_sent);
    std::cout << "Leader Client sent bytes: mean " << std::fixed
              << mean_leader_client_sent << ", std dev " << std_dev
              << std::endl;

    double mean_leader_client_received =
        sample_mean_communication(leader_client_received_bytes_all);
    std_dev = sample_std_communication(leader_client_received_bytes_all,
                                       mean_leader_client_received);
    std::cout << "Leader Client received bytes: mean " << std::fixed
              << mean_leader_client_received << ", std dev " << std_dev
              << std::endl;

    double mean_judge_sent = sample_mean_communication(judge_sent_bytes_all);
    std_dev = sample_std_communication(judge_sent_bytes_all, mean_judge_sent);
    std::cout << "Judge sent bytes: mean " << std::fixed << mean_judge_sent
              << ", std dev " << std_dev << std::endl;

    double mean_judge_received =
        sample_mean_communication(judge_received_bytes_all);
    std_dev =
        sample_std_communication(judge_received_bytes_all, mean_judge_received);
    std::cout << "Judge received bytes: mean " << std::fixed
              << mean_judge_received << ", std dev " << std_dev << std::endl;

    comp_csv << t << "," << mean_client_offline << "," << mean_client_online
             << "," << mean_leader_client << "," << mean_server_authorize << ","
             << mean_server_intersect << "," << mean_judge << "\n";

    comm_csv << t << "," << mean_client_sent << "," << mean_client_received
             << "," << mean_leader_client_sent << ","
             << mean_leader_client_received << "," << mean_server_sent_authorize
             << "," << mean_server_received_authorize << ","
             << mean_server_sent_intersect << ","
             << mean_server_received_intersect << "," << mean_judge_sent << ","
             << mean_judge_received << "\n";

    // Network Simulation
    size_t bandwidth_lan = 2500000000; // 2.5 GBps
    size_t bandwidth_0 = 125000000;    // 125 MBps
    size_t bandwidth_1 = 25000000;     // 25 MBps
    size_t bandwidth_2 = 6250000;      // 6.25 MBps
    size_t bandwidth_3 = 625000;       // 625 KBps

    const double LATENCY_LAN = 0.1;  // ms
    const double LATENCY_WAN = 80.0; // ms

    size_t messages =
        2 * t + 2; // 4 for authorize, t - 1 for sending r in intersect, t - 2
                   // to send to leader, 1 leader to server
#if defined(MPAPSI_MULTIPLE_ROUNDS) || defined(MPAPSI_MULTIPLE_ROUNDS_RING)
    messages += t - 1; // one more message per client for OPRF (compared to just
                       // server sending r)
#endif

    double total_comp_time = mean_client_offline + mean_client_online +
                             mean_leader_client + mean_server_authorize +
                             mean_server_intersect + mean_judge;
    double bandwidth_total_bytes =
        mean_server_sent_authorize + mean_server_sent_intersect +
        mean_judge_sent + mean_leader_client_sent +
        mean_client_sent * (t - 2); // all clients except leader send to leader
    std::cout << "\nTotal Computation Time (ms): " << total_comp_time
              << std::endl;
    std::cout << "Total Communication (bytes): " << bandwidth_total_bytes
              << std::endl;

    auto calc_net_time = [&](double latency_ms, double bandwidth_bps) {
      return (latency_ms * messages) +
             ((bandwidth_total_bytes / bandwidth_bps) * 1000.0) +
             total_comp_time;
    };

    size_t time_lan = calc_net_time(LATENCY_LAN, bandwidth_lan);
    double time_network_0 = calc_net_time(LATENCY_WAN, bandwidth_0);
    double time_network_1 = calc_net_time(LATENCY_WAN, bandwidth_1);
    double time_network_2 = calc_net_time(LATENCY_WAN, bandwidth_2);
    double time_network_3 = calc_net_time(LATENCY_WAN, bandwidth_3);

    std::cout << "\nSimulated Total Times (Communication + Computation):"
              << std::endl;
    std::cout << "Bandwidth 2.5 GBps, Latency " << time_lan << " ms (LAN)"
              << std::endl;
    std::cout << "Bandwidth 125 MBps, Latency " << time_network_0
              << " ms (1 Gbps)" << std::endl;
    std::cout << "Bandwidth 25 MBps, Latency " << time_network_1
              << " ms (200 Mbps)" << std::endl;
    std::cout << "Bandwidth 6.25 MBps, Latency " << time_network_2
              << " ms (20 Mbps)" << std::endl;
    std::cout << "Bandwidth 625 KBps, Latency " << time_network_3
              << " ms (5 Mbps)" << std::endl;

    sim_csv << t << "," << time_lan << "," << time_network_0 << ","
            << time_network_1 << "," << time_network_2 << "," << time_network_3
            << "\n";
  }
}
