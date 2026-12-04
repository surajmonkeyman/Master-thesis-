# Multi-Party Partial-Authorized Private Set Intersection (MPAPSI)

This repository implements the paper "Multi-party (Partial) Authorized Private Set Intersection". Specifically, this folder implements MPAPSI.

## Instructions
### Prerequisites
```
sudo apt update
sudo apt install build-essential cmake libgmp-dev libntl-dev
```

### Running instructions
#### Setting parameters
In the `main` function, you can choose which experiments and benchmarks to run. The important line to edit for benchmarking is:

```
benchmark(repetitions, number_of_parties_list, set_size_clients, set_size_server, p_fraction, false_positive_exponent);
```
The arguments and their expected types are:
- `repetitions` (`long`): the number of times to repeat each experiment 
- `number_of_parties_list` (`std::vector<long>`): list containing the varying number of parties (e.g., {2, 3, 5, 10, 20, 50}) you want to test in a single run
- `set_size_clients` (`long`): size of the input set for each client
- `set_size_server` (`long`): size of the input set for the server
- `p_fraction` (`int`): percentage of elements from the server's set to be revealed to the judge during authorization
- `false_positive_exponent` (`int`, optional): gives the target abort probability ($2^{\text{exponent}}$) for the Garbled Bloom Filter insertions; defaults to -30.

After completion, the benchmarking creates a `data` folder in the parent directory containing the following result files in CSV format:
- `computation.csv`: contains the mean computation time (in ms) per party and phase
- `communication.csv`: contains the mean bytes sent and received by each party
- `simulation.csv`: contains the projected total runtimes (computation + communication + network latency) for different simulated network speeds
- `false_positives.csv`: contains the exact number of false positives encountered in each individual repetition

#### Building
```
cd mpapsi/
mkdir build
cd build
cmake ..
```

#### Compiling
```
cmake --build . --config Release
```

#### Running
You choose between two protocol variants (single-round vs. multi-round) and two network topologies (star vs. ring).

**1. Multi-Round Variant**: uses OPRFs.
* To run with the **star topology** (heavy load on the leader client):
    ```
    ./mpapsi_multiple_rounds
    ```
* To run with the **ring topology** (sequential aggregation):
    ```
    ./mpapsi_multiple_rounds_ring
    ```

**2. Single-Round Variant**
* To run with the **star topology**:
    ```
    ./mpapsi_single_round
    ```
* To run with the **ring topology**:
    ```
    ./mpapsi_single_round_ring
    ```

### Running in the background:
```
nohup ./mpapsi_multiple_rounds > output.log 2>&1 &
# or
nohup ./mpapsi_single_round > output.log 2>&1 &
```

#### Checking if the process is still running:
```
ps aux | grep mpapsi_
```
