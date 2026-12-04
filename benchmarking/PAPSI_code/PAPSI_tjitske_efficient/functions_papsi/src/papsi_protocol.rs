use std::fs::OpenOptions;
use std::io::Write;
use ark_bls12_381::Fr;
use ark_std::iterable::Iterable;
use ed25519_dalek::{SigningKey, VerifyingKey, SECRET_KEY_LENGTH, SIGNATURE_LENGTH};
use random_number::random;
use rand::prelude::*;
use rayon::iter::IntoParallelRefIterator;
use rayon::iter::ParallelIterator;
use statrs::statistics::Statistics;
use std::time::Instant;
use ark_serialize::CanonicalSerialize;

use crate::authorization::*;
use crate::helpingfunctions::*;
use crate::intersection::*;



pub fn papsi_protocol(input : Vec<Vec<usize>>, filename : String, repetition: usize, p: f64) {

    let mut file: std::fs::File = OpenOptions::new()
    .create(true)
    .write(true)
    .truncate(true) // Clears previous content
    .open(filename)
    .expect("Failed to open file");

    writeln!(file, "time is in ms and standard deviation as well. The communication is in bytes. Repititions = {}", repetition).expect("Failed to write header");

    writeln!(file, "{:<15} {:<15} {:<10} {:<20} {:<20} {:<15} {:<15} {:<15} {:<15} {:<15}", "Set_client", "Set_server", "width", "Comm_authorize", "Comm_intersection", "Time_client_auth", "Time_client_inters", "Time_judge",  "Time_server",  "Total").expect("Failed to write header");

    //writeln!(file, "{:<15} {:<10} {:<20} {:<20} {:<15} {:<15} {:<15} {:<15} {:<15}", "Set client", "width", "Comm. aut stdev",  "Comm. int stdev", "Time setup", "Time client stdev",  "Time judge stdev",  "Time server stdev", "Total stdev").expect("Failed to write header");

    let setup_time_start = Instant::now();
    // First, we setup the parameters of the protocol
    //let gen2: G2Projective = G2Projective::generator();
    // Judge chooses sk and pk
    // let rand: u8 = random!();
    // let sk: Fr = Fr::from(rand);
    // let pk: G2Projective = gen2*sk;
    let secret_key_bytes: [u8; SECRET_KEY_LENGTH] = [
        157, 197, 77, 37, 239, 253, 190, 96,
        186, 132, 74, 37, 146, 236, 244, 96,
        197, 105, 68, 37, 123, 250, 105, 96,
        112, 159, 72, 37, 128, 174, 127, 96, ];

    let sk: SigningKey = SigningKey::from_bytes(&secret_key_bytes);
    let pk: VerifyingKey = sk.verifying_key();
    // Client chooses r
    let rand: u8 = random!();
    let r: Fr = Fr::from(rand);
    let size_r = r.serialized_size(ark_serialize::Compress::Yes);
    // Intialize the client ID
    //let p = 0.2;
    let client_id : u8 = 37;
    let setup_time = setup_time_start.elapsed().as_secs_f64();
    println!("setup time {}", setup_time*(1000_f64));

    //println!("end setup");
    //let mut p = 0;
    for index in input  {
        let n = index[0];
        let m = index[1];
        let width = index[2];

        // We want to compute the average of 10 runs so:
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
            
            let chosing = ((n as f64)*p) as usize;
            let mut indices: Vec<u32> = Vec::with_capacity(((n as f64)*p) as usize);
            indices.extend((0..n).choose_multiple(&mut thread_rng(), chosing).into_iter().map(|i| i as u32));

            let time_judge_1 = startjudge_1.elapsed().as_secs_f64();
            total += time_judge_1;

            // The client starts
            let startclient_auth = Instant::now();
            let hat_x: Vec<Fr> = build_hat_x(x.clone(), client_id, r);
            let (root_commit, proof_verkle, selected_x) = client_side_batch(&x, &hat_x, width, &indices);
            let client_aut_1 = startclient_auth.elapsed().as_secs_f64();
            total += client_aut_1;
            time_client_auth.push(client_aut_1);

            
            //The clients sends root_commit 
            let size_commit: usize = root_commit.serialized_size(ark_serialize::Compress::Yes);// The client sends their setsize
            let n_size: usize = 8;
            // The judge sends indices
            let size_indices: usize = indices.len()*4;

            //The client sends selected x 
            let size_sel_x: usize = selected_x.iter().map(|x: &Vec<u8>| x.len() ).sum();
            //THe client sends verkle proofs
            let size_proof_verkle: usize = proof_verkle.iter().map(|p: &Option<verkle_tree::ProofNode>| p.len()).sum();

            let startjudge = Instant::now();
            // judge computes the depth of the tree
            let depth_judge =(n.ilog(width))as usize;
            // If the judge approves they sign the root
            let signature_root = judge_side_batch(root_commit, r, proof_verkle, width, depth_judge,indices, selected_x, client_id, sk.clone());
            let time_judge_2 = startjudge.elapsed().as_secs_f64();
            total += time_judge_2;
            time_judge.push(time_judge_1 + time_judge_2);
            
            // The judge sends signature_root
            let size_signature: usize = SIGNATURE_LENGTH;

            band_authorize.push((size_commit +size_r + n_size + size_indices + size_sel_x + size_proof_verkle + size_signature) as f64);


            // Start client-server interaction 
            
            // The client than sends the signature together and hat_x to the server
            let size_hat_x: usize = hat_x.par_iter().map(|hat: &Fr| hat.serialized_size(ark_serialize::Compress::Yes)).sum();

            // Server does computation

            let startserver = Instant::now();
            let (hat_y, tilde_x) = server(y, hat_x.clone(), signature_root, pk, width, client_id);
            let server_1 = startserver.elapsed().as_secs_f64();
            total += server_1;
            time_server.push(server_1);

            // The server returns hay_y and tilde_x */
            let size_tilde_x: usize = tilde_x.par_iter().map(|tilde: &Fr| tilde.serialized_size(ark_serialize::Compress::Yes)).sum();
            let size_hat_y:usize = hat_y.par_iter().map(|hat: &Fr| hat.serialized_size(ark_serialize::Compress::Yes)).sum();

            band_intersect.push((size_commit + size_hat_x + size_tilde_x + size_hat_y) as f64);
        
            //Client computes intersection
            let startclient_inter = Instant::now();
            let _papsi_intersect = client_intersects(hat_y.clone(), tilde_x.clone(), r, x);
            let client_2 = startclient_inter.elapsed().as_secs_f64();
            total += client_2;
            time_client_inter.push(client_2);
            time_total.push(total);

            // let set_papsi: HashSet<Vec<u8>> = papsi_intersect.iter().cloned().collect();
            // let set_ideal: HashSet<Vec<u8>> = real_intersect.iter().cloned().collect();
            // //println!("intersection length {}", set_ideal.len()); 
            // println!("{}", set_papsi == set_ideal);
        }

        writeln!(file, "{:<15} {:<15} {:<10} {:<20.0} {:<20.0} {:<15.3} {:<15.3} {:<15.3} {:<15.3} {:<15.3}", n, m, width, (&band_authorize).mean(), (&band_intersect).mean(), (&time_client_auth).mean()*(1000_f64), (&time_client_inter).mean()*(1000_f64), (&time_judge).mean()*(1000_f64), (&time_server).mean()*(1000_f64),(&time_total).mean()*(1000_f64) ).expect("Failed to write header");
        //writeln!(file, "{:<15} {:<15} {:<10} {:<20.3} {:<20.3} {:<15.3} {:<15.3} {:<15.3} {:<15.3} {:<15.3} ", "std dev ", " ", " ", band_authorize.std_dev(),band_intersect.std_dev(), time_client_auth.std_dev()*(1000_f64), time_client_inter.std_dev()*(1000_f64), time_judge.std_dev()*(1000_f64), time_server.std_dev()*(1000_f64),  time_total.std_dev()*(1000_f64)).expect("Failed to write header");
    }

}

