use std::fs::OpenOptions;
use std::io::Write;
use ark_std::iterable::Iterable;
use ed25519_dalek::{SigningKey, VerifyingKey, SECRET_KEY_LENGTH, SIGNATURE_LENGTH};
use random_number::random;
use rand::prelude::*;
use rayon::iter::IntoParallelRefIterator;
use rayon::iter::ParallelIterator;
use statrs::statistics::Statistics;
use verkle_tree::paramgen_from_seed;
use std::time::Instant;
use verkle_tree::{ProofNode_point as ProofNode, COMMIT_LEN};

use functions_papsi_point::*;

pub fn papsi_merkle_p(input : Vec<usize>, filename : String, repetition: usize) {

    let mut file: std::fs::File = OpenOptions::new()
    .create(true)
    .write(true)
    .truncate(true) // Clears previous content
    .open(filename)
    .expect("Failed to open file");

    writeln!(file, "time is in ms and standard deviation as well. The communication is in bytes. Repititions = {}", repetition).expect("Failed to write header");


    let n = input[0];
    let m = input[1];
    writeln!(file, "Set client = {}, Set server = {}", n, m).expect("Failed to write header");

    writeln!(file, "{:<10} {:<20} {:<20} {:<15} {:<15} {:<15} {:<15} {:<15}", "p", "Comm_authorize", "Comm_intersection", "Client_auth", "Client_int", "Time_judge",  "Time_server",  "Total").expect("Failed to write header");


    let filename_std = format!("results/percentage_std_point_rep_{}.txt", repetition);
    let mut file_std: std::fs::File = OpenOptions::new()
    .create(true)
    .write(true)
    .truncate(true) // Clears previous content
    .open(filename_std)
    .expect("Failed to open file");

    writeln!(file_std, "{:<20} {:<20} {:<15} {:<15} {:<15}  {:<15}  {:<15} ", "Comm_authorize_std", "Comm_intersection_std", "Time_client_auth_std", "Time_client_inters_std", "Time_judge_std",  "Time_server_std",  "Total_std").expect("Failed to write header");

    
    let setup_time_start = Instant::now();
    // First, we setup the parameters of the protocol
    let secret_key_bytes: [u8; SECRET_KEY_LENGTH] = [
        157, 197, 77, 37, 239, 253, 190, 96,
        186, 132, 74, 37, 146, 236, 244, 96,
        197, 105, 68, 37, 123, 250, 105, 96,
        112, 159, 72, 37, 128, 174, 127, 96, ];

    let sk: SigningKey = SigningKey::from_bytes(&secret_key_bytes);
    let pk: VerifyingKey = sk.verifying_key();
    // Client chooses r
    let r: u8 = random!();
    let size_r = 1;
    // Client has to choose r1 for the Merkle tree
    let r1: u8 = random!();
    // Intialize the client ID
    let client_id : u8 = 37;
    let setup_time = setup_time_start.elapsed().as_secs_f64();
    println!("setup time {}", setup_time*(1000_f64));

    for percentage in (10 .. 110).step_by(10)  {
        let p: f64 = (percentage as f64)/(100_f64) ;
        // We want to compute the average of several runs so:
        let mut band_authorize: Vec<f64> = Vec::new();
        let mut band_intersect: Vec<f64> = Vec::new();
        let mut time_client_auth: Vec<f64> = Vec::new();
        let mut time_client_inter: Vec<f64> = Vec::new();
        let mut time_judge: Vec<f64> = Vec::new();
        let mut time_server: Vec<f64> = Vec::new();
        let mut time_total: Vec<f64> = Vec::new();
        for _run in 0 .. repetition {
            let database = "passwords".to_string();
            let mut x: Vec<Vec<u8>> = Vec::with_capacity(n);
            let mut y: Vec<Vec<u8>> = Vec::with_capacity(m);
            if database == "passwords"{
                println!("We run on real world data");
                x = functions_papsi_merkle::get_receiver_data(n);
                y = functions_papsi_merkle::get_sender_data(m);
            }
            else {
                println!("!!!!!!");
                println!("PAY ATTENTION THIS IN ON SYNTHETIC DATA");
                println!("!!!!!!");
                x = functions_papsi_merkle::generate_cretit_cards(n);
                y = functions_papsi_merkle::generate_cretit_cards(m);
            }
            let mut total: f64 = 0 as f64;
            let startjudge_1 = Instant::now();
            
            let mut indices: Vec<u32> = Vec::with_capacity(((n as f64)*p) as usize);
            if p <100_f64 {
                let chosing = ((n as f64)*p) as usize;
                indices.extend((0..n).choose_multiple(&mut thread_rng(), chosing).into_iter().map(|i| i as u32));
            }
            else {
                indices = (0..n).map(|i| i as u32).collect();
            }

            let time_judge_1 = startjudge_1.elapsed().as_secs_f64();
            total += time_judge_1;

            // The client starts
            let startclient_auth = Instant::now();
            let blind_x: Vec<Vec<u8>> = functions_papsi_merkle::blind_merkle_x(x.clone(), client_id, r1 as u32);
            let hat_x: Vec<u32> = functions_papsi_merkle::build_hat_x(blind_x.clone(), client_id, r);
            let leaves: Vec<[u8; 32]>= functions_papsi_merkle::hash_to_leaves(&hat_x);
            let (root_commit, proof_merkle, selected_x,  selected_blind, proof_eea_s, proof_eea_t_i) = functions_papsi_merkle::client_side_batch(&x, blind_x, client_id, r1, leaves, &indices);
            let client_aut_1 = startclient_auth.elapsed().as_secs_f64();
            total += client_aut_1;
            time_client_auth.push(client_aut_1);

            
            //The clients sends root_commit 
            let size_commit: usize = root_commit.len();
            // The client sends their setsize
            let n_size: usize = 8;
            // The judge sends indices
            let size_indices: usize = indices.len()*4;

            //The client sends selected x 
            let size_sel_x: usize = selected_x.par_iter().map(|x: &Vec<u8>| x.len() ).sum();
            //THe client sends verkle proofs
            let size_proof_verkle: usize = proof_merkle.len();

            let startjudge = Instant::now();
            // judge computes the depth of the tree
            //let depth_judge =(n.ilog(width) -1)as usize;
            // If the judge approves they sign the root
            let signature_root = functions_papsi_merkle::judge_side_batch(root_commit, r, proof_merkle,indices, selected_x,  selected_blind, client_id, sk.clone(), n, proof_eea_s, proof_eea_t_i);
           let time_judge_2 = startjudge.elapsed().as_secs_f64();
            total += time_judge_2;
            time_judge.push(time_judge_1 + time_judge_2);

            // The judge sends signature_root
            let size_signature: usize = SIGNATURE_LENGTH;

            band_authorize.push((size_commit +size_r + n_size + size_indices + size_sel_x + size_proof_verkle + size_signature) as f64);


            // Start client-server interaction
            // The client than sends the signature together and hat_x to the server
            let size_hat_x: usize = hat_x.len()*4;

            // Server does computation

            let startserver = Instant::now();
            let (hat_y, tilde_x) = functions_papsi_merkle:: server(y, hat_x.clone(), signature_root, pk, client_id);
            let server_1 = startserver.elapsed().as_secs_f64();
            total += server_1;
            time_server.push(server_1);

            // The server returns hat_y and tilde_x */
            let size_tilde_x: usize = tilde_x.len()*4;
            let size_hat_y:usize = hat_y.len()*4;

            //println!("server has constructed hilde and hat");

            band_intersect.push((size_signature + size_hat_x + size_tilde_x + size_hat_y) as f64);
        
            //Client computes intersection    
            let startclient_inter = Instant::now();
            //let _papsi_intersect = client_intersects(hat_y.clone(), tilde_x.clone(), r, x);
            let _papsi_intersect = functions_papsi_merkle::client_intersects(&hat_y, tilde_x.clone(), r, x);
            let client_2 = startclient_inter.elapsed().as_secs_f64();
            total += client_2;
            time_client_inter.push(client_2);
            time_total.push(total);

        }


        writeln!(file, "{:<10.1} {:<20.0} {:<20.0} {:<15.3} {:<15.3} {:<15.3} {:<15.3} {:<15.3}", p, (&band_authorize).mean(), (&band_intersect).mean(), (&time_client_auth).mean()*(1000_f64), (&time_client_inter).mean()*(1000_f64), (&time_judge).mean()*(1000_f64), (&time_server).mean()*(1000_f64),(&time_total).mean()*(1000_f64) ).expect("Failed to write header");
    }

}

pub fn papsi_point_p(input : Vec<usize>, filename : String, repetition: usize) {

    let mut file: std::fs::File = OpenOptions::new()
    .create(true)
    .write(true)
    .truncate(true) // Clears previous content
    .open(filename)
    .expect("Failed to open file");

    writeln!(file, "time is in ms and standard deviation as well. The communication is in bytes. Repititions = {}", repetition).expect("Failed to write header");


    let n = input[0];
    let m = input[1];
    let width = input[2];
    writeln!(file, "Set client = {}, Set server = {}, width = {}", n, m, width).expect("Failed to write header");

    writeln!(file, "{:<10} {:<20} {:<20} {:<15} {:<15} {:<15} {:<15} {:<15}", "p", "Comm_authorize", "Comm_intersection", "Client_auth", "Client_int", "Time_judge",  "Time_server",  "Total").expect("Failed to write header");
    
    // parameters for the vector commitments
    let (prover_params, verifier_params) =
    paramgen_from_seed("This is our Favourite very very long Seed", 0, width).unwrap();

    let setup_time_start = Instant::now();
    // First, we setup the parameters of the protocol
    let secret_key_bytes: [u8; SECRET_KEY_LENGTH] = [
        157, 197, 77, 37, 239, 253, 190, 96,
        186, 132, 74, 37, 146, 236, 244, 96,
        197, 105, 68, 37, 123, 250, 105, 96,
        112, 159, 72, 37, 128, 174, 127, 96, ];

    let sk: SigningKey = SigningKey::from_bytes(&secret_key_bytes);
    let pk: VerifyingKey = sk.verifying_key();
    // Client chooses r
    let r: u8 = random!();
    let size_r = 1;
    // Intialize the client ID
    let client_id : u8 = 37;
    let setup_time = setup_time_start.elapsed().as_secs_f64();
    println!("setup time {}", setup_time*(1000_f64));

    for percentage in (10 .. 110).step_by(10)  {
        let p: f64 = (percentage as f64)/(100_f64) ;
        // We want to compute the average of several runs so:
        let mut band_authorize: Vec<f64> = Vec::new();
        let mut band_intersect: Vec<f64> = Vec::new();
        let mut time_client_auth: Vec<f64> = Vec::new();
        let mut time_client_inter: Vec<f64> = Vec::new();
        let mut time_judge: Vec<f64> = Vec::new();
        let mut time_server: Vec<f64> = Vec::new();
        let mut time_total: Vec<f64> = Vec::new();
        for _run in 0 .. repetition {
            let database = "passwords".to_string();
            let mut x: Vec<Vec<u8>> = Vec::with_capacity(n);
            let mut y: Vec<Vec<u8>> = Vec::with_capacity(m);
            if database == "passwords"{
                println!("We run on real world data");
                x = get_receiver_data(n);
                y = get_sender_data(m);
            }
            else {
                println!("!!!!!!");
                println!("PAY ATTENTION THIS IN ON SYNTHETIC DATA");
                println!("!!!!!!");
                x = generate_cretit_cards(n);
                y = generate_cretit_cards(m);
            }
            let mut total: f64 = 0 as f64;
            let startjudge_1 = Instant::now();
            
            let mut indices: Vec<u32> = Vec::with_capacity(((n as f64)*p) as usize);
            if p <100_f64 {
                let chosing = ((n as f64)*p) as usize;
                indices.extend((0..n).choose_multiple(&mut thread_rng(), chosing).into_iter().map(|i| i as u32));
            }
            else {
                indices = (0..n).map(|i| i as u32).collect();
            }

            let time_judge_1 = startjudge_1.elapsed().as_secs_f64();
            total += time_judge_1;

            // The client starts
            let startclient_auth = Instant::now();
            let hat_x: Vec<u32> = functions_papsi_point::build_hat_x(x.clone(), client_id, r);
            let leaves: Vec<Vec<u8>> = hash_to_leaves(&hat_x);
            let (root_commit, proof_verkle, selected_x) = client_auth(&x, &leaves, width, &indices, prover_params.clone());
            let client_aut_1 = startclient_auth.elapsed().as_secs_f64();
            total += client_aut_1;
            time_client_auth.push(client_aut_1);

            
            //The clients sends root_commit 
            let size_commit: usize = COMMIT_LEN;
            // The client sends their setsize
            let n_size: usize = 8;
            // The judge sends indices
            let size_indices: usize = indices.len()*4;

            //The client sends selected x 
            let size_sel_x: usize = selected_x.par_iter().map(|x: &Vec<u8>| x.len() ).sum();
            //THe client sends verkle proofs
            let size_proof_verkle: usize = proof_verkle.par_iter().map(|p: &Option<ProofNode>| p.len()).sum();

            let startjudge = Instant::now();
            // judge computes the depth of the tree
            let depth_judge =(n.ilog(width))as usize;
            // If the judge approves they sign the root
            let signature_root = judge(root_commit, r, proof_verkle, width, depth_judge,indices, selected_x, client_id, sk.clone(), verifier_params.clone());
           let time_judge_2 = startjudge.elapsed().as_secs_f64();
            total += time_judge_2;
            time_judge.push(time_judge_1 + time_judge_2);

            // The judge sends signature_root
            let size_signature: usize = SIGNATURE_LENGTH;

            band_authorize.push((size_commit +size_r + n_size + size_indices + size_sel_x + size_proof_verkle + size_signature) as f64);


            // Start client-server interaction
            // The client than sends the signature together and hat_x to the server
            let size_hat_x: usize = hat_x.len()*4;

            // Server does computation

            let startserver = Instant::now();
            let (hat_y, tilde_x) = server(y, hat_x.clone(), signature_root, pk, width, client_id, prover_params.clone());
            let server_1 = startserver.elapsed().as_secs_f64();
            total += server_1;
            time_server.push(server_1);

            // The server returns hat_y and tilde_x */
            let size_tilde_x: usize = tilde_x.len()*4;
            let size_hat_y:usize = hat_y.len()*4;

            //println!("server has constructed hilde and hat");

            band_intersect.push((size_signature + size_hat_x + size_tilde_x + size_hat_y) as f64);
        
            //Client computes intersection    
            let startclient_inter = Instant::now();
            //let _papsi_intersect = client_intersects(hat_y.clone(), tilde_x.clone(), r, x);
            let _papsi_intersect = client_intersects(&hat_y, tilde_x.clone(), r, x);
            let client_2 = startclient_inter.elapsed().as_secs_f64();
            total += client_2;
            time_client_inter.push(client_2);
            time_total.push(total);

        }


        writeln!(file, "{:<10.1} {:<20.0} {:<20.0} {:<15.3} {:<15.3} {:<15.3} {:<15.3} {:<15.3}", p, (&band_authorize).mean(), (&band_intersect).mean(), (&time_client_auth).mean()*(1000_f64), (&time_client_inter).mean()*(1000_f64), (&time_judge).mean()*(1000_f64), (&time_server).mean()*(1000_f64),(&time_total).mean()*(1000_f64) ).expect("Failed to write header");

    }

}

fn main () {
    let repetition = 10;

    let size_n = usize::pow(2,16);
    let size_m = usize::pow(2,10);
    let input_merkle = vec![size_n, size_m];
    let input = vec![size_n, size_m, 256];

    let filename = "results/percentage_merkle.txt".to_string();
    papsi_merkle_p(input_merkle, filename, repetition);

    let filename = "results/percentage_point.txt".to_string();
    papsi_point_p(input, filename, repetition);
   }
