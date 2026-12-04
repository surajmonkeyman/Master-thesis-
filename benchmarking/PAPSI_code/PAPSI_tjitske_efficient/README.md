# Bandwidth Efficient Partially Authorized PSI
## with Verkle Trees and Rational Adversaries

This repository implements partially authorized private set intersection protocols.\
(1) An partial APSI protocol based on a Merkle tree\
(2) An partial APSI protocol based on a Verkle tree with the kzg commitment scheme\
(3) An partial APSI protocol based on a Verkle tree with pointproofs.

The protocols can be found in their own folders. All functions that are needed for the protocols 
can be found in the same folder.\
In the main folder a folder src/bin exists, in this directory there are several files for benchmarks.\
Everything is implemented in Rust and a natural way to speed up the runtime is to run the protocols 
with an extra `--release`.

Start your protocol by finding the correct width of the Verkle tree, use:\
`cargo run --bin benchmark_widths --release`

Then the paper evaluates the influence of different percentages, use:\
`cargo run --bin benchmark_p --release`

To run benchmarks to test bandwidth, use:\
`cargo run --bin benchmark_bandwidth --release`

Run the values of the table in the paper use:\
`cargo run --bin create_table --release`

To get the required database files on which we ran the experiments, merge the files in the folder `database`. 
1. Merge the two files with the name that start with Common-* to a file called `Receiver.txt`.
2. Merge the two files with the name that start with Database-* to a file called `Sender.txt`.
3. Move the files to the root of the project. 

The current version of the paper evaluates the Partial-APSI protocol on IP addresses, unfortunately these take a lot of space, and we are unable to upload them to GitHub. One can create files locally with Faker, see the file Faker.txt. The runtime is however somewhat similar if one uses the real world database on passwords. 

*Passwords:*\
Imagine the scenario where the receiver has a list from RockYou and passwords found by MD5-decrypter. The sender possesses a list of the 10 million most common passwords, as well as the most frequent Chinese and Dutch passwords; several lists had to be merged to achieve sets of $2^{24}$ unique passwords. 