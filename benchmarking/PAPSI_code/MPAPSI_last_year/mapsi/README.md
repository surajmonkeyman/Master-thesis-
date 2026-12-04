# Multi-Party Authorized Private Set Intersection (MAPSI)
This repository implements the paper "Multi-party (Partial) Authorized Private Set Intersection". Specifically, this folder implements MAPSI.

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
benchmark(repetitions, number_of_parties_list, set_size_clients, set_size_server, false_positive_exponent);
```
The arguments and their expected types are:
- `repetitions` (`long`): the number of times to repeat each experiment 
- `number_of_parties_list` (`std::vector<long>`): list containing the varying number of parties (e.g., {2, 3, 5, 10, 20, 50}) you want to test in a single run
- `set_size_clients` (`long`): size of the input set for each client
- `set_size_server` (`long`): size of the input set for the server
- `false_positive_exponent` (`int`, optional): gives the target abort probability ($2^{\text{exponent}}$) for the Garbled Bloom Filter insertions; defaults to -30.

After completion, the benchmarking creates a `data` folder in the parent directory containing the following result files in CSV format:
- `computation.csv`: contains the mean computation time (in ms) per party and phase
- `communication.csv`: contains the mean bytes sent and received by each party
- `simulation.csv`: contains the projected total runtimes (computation + communication + network latency) for different simulated network speeds
- `false_positives.csv`: contains the exact number of false positives encountered in each individual repetition

#### Building
```
cd mapsi/
mkdir build
cd build
cmake ..
```

#### Compiling
```
cmake --build . --config Release
```

#### Running
You can choose to execute the protocol using either the **star topology** (default) or the **ring topology**.

To run the standard **star topology** (where a leader client aggregates all filters):
```
./mapsi
```
To run the **ring topology** (where aggregation happens sequentially from client to client):
```
./mapsi_ring
```

### Running in the background:
```
nohup ./mapsi > output.log 2>&1 &
```

#### Checking if the process is still running:
```
ps aux | grep mapsi 
```

