use std::{fs::OpenOptions, iter::repeat_with};
use std::io::Write;
use ark_std::iterable::Iterable;
use ed25519_dalek::{SigningKey, VerifyingKey, SECRET_KEY_LENGTH, SIGNATURE_LENGTH};
use random_number::random;
use rand::prelude::*;
use statrs::statistics::Statistics;
use std::time::Instant;
use verkle_tree::{paramgen_from_seed, ProofNode_point as ProofNode, COMMIT_LEN};


use functions_papsi_point::*;

pub fn papsi_point_table(input : Vec<Vec<usize>>, filename : String, repetition: usize) {

    let mut file: std::fs::File = OpenOptions::new()
    .create(true)
    .write(true)
    .truncate(true) // Clears previous content
    .open(filename)
    .expect("Failed to open file");

    // let mut file_std: std::fs::File = OpenOptions::new()
    // .create(true)
    // .write(true)
    // .truncate(true) // Clears previous content
    // .open("results/table_std_dev.txt")
    // .expect("Failed to open file");

    writeln!(file, "time is in ms. The communication is in bytes. Repititions = {}", repetition).expect("Failed to write header");

    writeln!(file, "{:<15} {:<3} {:<15} {:<3} {:<10} {:<3} {:<10} {:<3} {:<10} {:<3} {:<10} {:<3} {:<10} {:<3} {:<10} {:<3} {:<10}  {:<3} {:<10} {:<3} {:<10} {:<3} {:<10}",
    "Set_client",  " & ","Set_server",  " & ", "Comm_auth", " & ","Comm_inter", " & ", "Time_judge", " & ", "Time_C", " & ", "Time_S",  " & ", "LAN", " & ","1000Mbps"," & ", "200Mbps"," & ", "20Mbps", " & ", "5Mbps" ).expect("Failed to write header");

    //writeln!(file_std, "{:<10} {:<20.3} {:<20.3} {:<15.3} {:<15.3} {:<15.3} {:<15.3} {:<15.3} ", "std dev ", "Comm_aut", "Comm_inter", "Judge",  "C_aut", "C_inter", "Server",  "Total").expect("Failed to write header");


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
    let r: u8 = random!();
    let size_r = 1;
    // Intialize the client ID
    let p = 0.2;
    let client_id : u8 = 37;
    let setup_time = setup_time_start.elapsed().as_secs_f64();
    println!("setup time {}", setup_time*(1000_f64));

    //println!("end setup");
    //let mut p = 0;
    for index in input  {
        let n = index[0];
        let m = index[1];
        let width = index[2];
        println!("set n = {} set m = {}", n, m);
        println!(" ");
        
        // parameters for the vector commitments
        let (prover_params, verifier_params) =
        paramgen_from_seed("This is our Favourite very very long Seed", 0, width).unwrap();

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
            
            println!("data is loaded");
            //let startideal = Instant::now();
            //let real_intersect = ideal_functionality(&x, &y);
            //time_ideal.push(startideal.elapsed().as_secs_f64());

            // The intices the judge questions
            //let indices: Vec<usize> = (0..=(n-1)).choose_multiple(&mut thread_rng(),((n as f64*p) as usize));
            let mut total: f64 = 0 as f64;
            let startjudge_1 = Instant::now();
            
            let chosing = ((n as f64)*p) as usize;
            let mut indices: Vec<u32> = Vec::with_capacity(((n as f64)*p) as usize);
            indices.extend((0..n).choose_multiple(&mut thread_rng(), chosing).into_iter().map(|i| i as u32));

            let time_judge_1 = startjudge_1.elapsed().as_secs_f64();
            total += time_judge_1;
            
            println!("judge sampled indices");

            // The client starts
            let startclient_auth = Instant::now();
            let hat_x: Vec<u32> = build_hat_x(x.clone(), client_id, r);
            let leaves: Vec<Vec<u8>> = hash_to_leaves(&hat_x);
            let (root_commit, proof_verkle, selected_x) = client_auth(&x, &leaves, width, &indices, prover_params.clone());
            let client_aut_1 = startclient_auth.elapsed().as_secs_f64();
            total += client_aut_1;
            time_client_auth.push(client_aut_1);
            println!("Client done");

            //The clients sends root_commit 
            let size_commit: usize = COMMIT_LEN;
            // The client sends their setsize
            let n_size: usize = 8;
            // The judge sends indices
            let size_indices: usize = indices.len()*4;

            //The client sends selected x 
            let size_sel_x: usize = selected_x.iter().map(|x: &Vec<u8>| x.len() ).sum();
            //THe client sends verkle proofs
            let size_proof_verkle: usize = proof_verkle.iter().map(|p: &Option<ProofNode>| p.len()).sum();
            println!("client send everything");

            let startjudge = Instant::now();
            // judge computes the depth of the tree
            let depth_judge =(n.ilog(width))as usize;
            // If the judge approves they sign the root
            let signature_root = judge(root_commit, r, proof_verkle, width, depth_judge,indices, selected_x, client_id, sk.clone(), verifier_params.clone());
            let time_judge_2 = startjudge.elapsed().as_secs_f64();
            total += time_judge_2;
            time_judge.push(time_judge_1 + time_judge_2);
            println!("Judge done");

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
            println!("server has done chek");
            // The server returns hay_y and tilde_x */
            let size_tilde_x: usize = tilde_x.len()*4;
            let size_hat_y:usize = hat_y.len()*4;

            band_intersect.push((size_signature + size_hat_x + size_tilde_x + size_hat_y) as f64);
        
            //Client computes intersection    
            let startclient_inter = Instant::now();
            //let _papsi_intersect = client_intersects(hat_y.clone(), tilde_x.clone(), r, x);
            let _papsi_intersect = client_intersects(&hat_y, tilde_x.clone(), r, x);
            let client_2 = startclient_inter.elapsed().as_secs_f64();
            total += client_2;
            time_client_inter.push(client_2);
            time_total.push(total);
            println!("client done");

            // let set_papsi: HashSet<Vec<u8>> = papsi_intersect.iter().cloned().collect();
            // let set_ideal: HashSet<Vec<u8>> = real_intersect.iter().cloned().collect();
            // //println!("intersection length {} found intersection {}", set_ideal.len(), set_papsi.len()); 
            
            // if set_papsi.len() < set_ideal.len(){
            //     println!("false positves {}",  set_ideal.len() - set_papsi.len());
            // }
            // else if set_papsi.len() > set_ideal.len(){
            //     println!("false positves {}",  set_papsi.len()- set_ideal.len() );
            // }
            // else {
            //     println!("{}", set_papsi == set_ideal);
            // };
        }


    
        let byte_per_sec_lan: f64 = 2500000000_f64;
        let byte_per_sec_0: f64 = 125000000_f64;
        let byte_per_sec_1: f64 = 25000000_f64;
        let byte_per_sec_2: f64 = 6250000_f64;
        let byte_per_sec_3: f64 = 625000_f64;
        let messages: f64 = 5_f64;
        let total: f64 = (&time_total).mean()*(1000_f64);

        let bandwidht = (&band_authorize).mean() + (&band_intersect).mean();
        let network_lan = 0.0001* messages + (bandwidht/byte_per_sec_lan) + total;  
        let network_0 = 0.08* messages + (bandwidht/byte_per_sec_0)+ total; 
        let network_1 = 0.08* messages + (bandwidht/byte_per_sec_1)+ total; 
        let network_2 = 0.08* messages + (bandwidht/byte_per_sec_2)+ total; 
        let network_3 = 0.08* messages + (bandwidht/byte_per_sec_3)+ total; 

        writeln!(file, "{:<15.0} {:<3} {:<15.0} {:<3} {:<10.0} {:<3} {:<10.0} {:<3} {:<10.0} {:<3} {:<10.0} {:<3} {:<10.0} {:<3} {:<10.0} {:<3} {:<10.0}  {:<3} {:<10.0} {:<3}  {:<10.0} {:<3} {:<10.0}", n, " & ", m, " & ",(&band_authorize).mean()/(1000_f64)," & ",(&band_intersect).mean()/(1000_f64)," & ", (&time_judge).mean()*(1000_f64)," & ", (&time_client_auth).mean()*(1000_f64) + (&time_client_inter).mean()*(1000_f64)," & ", (&time_server).mean()*(1000_f64)," & ", network_lan, " & ",network_0," & ", network_1," & ", network_2, " & ", network_3 ).expect("Failed to write header");
        
        // writeln!(file_std, "{:<10} {:<20.3} {:<20.3} {:<15.3} {:<15.3} {:<15.3} {:<15.3} {:<15.3} ", "std dev ", band_authorize.std_dev(),band_intersect.std_dev(), time_judge.std_dev()*(1000_f64),  time_client_auth.std_dev()*(1000_f64), time_client_inter.std_dev()*(1000_f64), time_server.std_dev()*(1000_f64),  time_total.std_dev()*(1000_f64)).expect("Failed to write header");
    }

}


pub fn papsi_merkle_table(input : Vec<Vec<usize>>, filename : String, repetition: usize) {

    let mut file: std::fs::File = OpenOptions::new()
    .create(true)
    .write(true)
    .truncate(true) // Clears previous content
    .open(filename)
    .expect("Failed to open file");

    // let mut file_std: std::fs::File = OpenOptions::new()
    // .create(true)
    // .write(true)
    // .truncate(true) // Clears previous content
    // .open("results/table_std_dev.txt")
    // .expect("Failed to open file");

    writeln!(file, "time is in ms. The communication is in bytes. Repititions = {}", repetition).expect("Failed to write header");

    writeln!(file, "{:<15} {:<3} {:<15} {:<3} {:<10} {:<3} {:<10} {:<3} {:<10} {:<3} {:<10} {:<3} {:<10} {:<3} {:<10} {:<3} {:<10}  {:<3} {:<10} {:<3} {:<10} {:<3} {:<10}",
    "Set_client",  " & ","Set_server",  " & ", "Comm_auth", " & ","Comm_inter", " & ", "Time_judge", " & ", "Time_C", " & ", "Time_S",  " & ", "LAN", " & ","1000Mbps"," & ", "200Mbps"," & ", "20Mbps", " & ", "5Mbps" ).expect("Failed to write header");

    //writeln!(file_std, "{:<10} {:<20.3} {:<20.3} {:<15.3} {:<15.3} {:<15.3} {:<15.3} {:<15.3} ", "std dev ", "Comm_aut", "Comm_inter", "Judge",  "C_aut", "C_inter", "Server",  "Total").expect("Failed to write header");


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
    let r: u8 = random!();
    let size_r = 1;
    // Client has to choose r1 for the Merkle tree
    let r1: u8 = random!();
    // Intialize the client ID
    let p = 0.2;
    let client_id : u8 = 37;
    let setup_time = setup_time_start.elapsed().as_secs_f64();
    println!("setup time {}", setup_time*(1000_f64));

    //println!("end setup");
    //let mut p = 0;
    for index in input  {
        let n = index[0];
        let m = index[1];
        println!("set n = {} set m = {}", n, m);
        println!(" ");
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
            println!("data is loaded");       
            
            //let startideal = Instant::now();
            //let real_intersect = functions_papsi_merkle::ideal_functionality(&x, &y);
            //time_ideal.push(startideal.elapsed().as_secs_f64());

            // The intices the judge questions
            //let indices: Vec<usize> = (0..=(n-1)).choose_multiple(&mut thread_rng(),((n as f64*p) as usize));
            let mut total: f64 = 0 as f64;
            let startjudge_1 = Instant::now();
            
            let chosing = ((n as f64)*p) as usize;
            let mut indices: Vec<u32> = Vec::with_capacity(((n as f64)*p) as usize);
            indices.extend((0..n).choose_multiple(&mut thread_rng(), chosing).into_iter().map(|i| i as u32));

            let time_judge_1 = startjudge_1.elapsed().as_secs_f64();
            total += time_judge_1;
            
            println!("judge sampled indices");

            // The client starts
            let startclient_auth = Instant::now();
            let blind_x: Vec<Vec<u8>> = functions_papsi_merkle::blind_merkle_x(x.clone(), client_id, r1 as u32);
            let hat_x: Vec<u32> = functions_papsi_merkle::build_hat_x(blind_x.clone(), client_id, r);
            let leaves: Vec<[u8; 32]>= functions_papsi_merkle::hash_to_leaves(&hat_x);
            let (root_commit, proof_merkle, selected_x,  selected_blind, proof_eea_s, proof_eea_t_i) = functions_papsi_merkle::client_side_batch(&x, blind_x, client_id, r1, leaves, &indices);
            let client_aut_1 = startclient_auth.elapsed().as_secs_f64();
            total += client_aut_1;
            time_client_auth.push(client_aut_1);
            println!("Client is done");
            
            //The clients sends root_commit 
            let size_commit: usize = root_commit.len();
            // The client sends their setsize
            let n_size: usize = 8;
            // The judge sends indices
            let size_indices: usize = indices.len()*4;

            //The client sends selected x 
            let size_sel_x: usize = selected_x.iter().map(|x: &Vec<u8>| x.len() ).sum();
            //THe client sends merkle proofs
            let size_proof_merkle: usize = proof_merkle.len();//The client sends EEA proofs
            let size_eea: usize = proof_eea_t_i.iter().map(|t: &Vec<u8>| t.len() ).sum();
            let size_eea: usize = size_eea +1;
            println!("Client send everything");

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
                println!("judge authorize done");
            band_authorize.push((size_commit +size_r + n_size + size_indices + size_sel_x + size_proof_merkle + size_signature + size_eea) as f64);

            // Start client-server interaction
            // The client than sends the signature together and hat_x to the server
            let size_hat_x: usize = hat_x.len()*4;

            // Server does computation

            let startserver = Instant::now();
            let (hat_y, tilde_x) = functions_papsi_merkle::server(y, hat_x.clone(), signature_root, pk, client_id);
            let server_1 = startserver.elapsed().as_secs_f64();
            total += server_1;
            time_server.push(server_1);
            // The server returns hat_y and tilde_x */
            let size_tilde_x: usize = tilde_x.len()*4;
            let size_hat_y:usize = hat_y.len()*4;
                println!("Server done");

            band_intersect.push((size_signature + size_hat_x + size_tilde_x + size_hat_y) as f64);
        
            //Client computes intersection    
            let startclient_inter = Instant::now();
            //let _papsi_intersect = client_intersects(hat_y.clone(), tilde_x.clone(), r, x);
            let _papsi_intersect = client_intersects(&hat_y, tilde_x.clone(), r, x);
            let client_2 = startclient_inter.elapsed().as_secs_f64();
            total += client_2;
            time_client_inter.push(client_2);
            time_total.push(total);
            println!("Client done");
        }

    
        let byte_per_sec_lan: f64 = 2500000000_f64;
        let byte_per_sec_0: f64 = 125000000_f64;
        let byte_per_sec_1: f64 = 25000000_f64;
        let byte_per_sec_2: f64 = 6250000_f64;
        let byte_per_sec_3: f64 = 625000_f64;
        let messages: f64 = 5_f64;
        let total: f64 = (&time_total).mean()*(1000_f64);

        let bandwidht = (&band_authorize).mean() + (&band_intersect).mean();
        let network_lan = 0.0001* messages + (bandwidht/byte_per_sec_lan) + total;  
        let network_0 = 0.08* messages + (bandwidht/byte_per_sec_0)+ total; 
        let network_1 = 0.08* messages + (bandwidht/byte_per_sec_1)+ total; 
        let network_2 = 0.08* messages + (bandwidht/byte_per_sec_2)+ total; 
        let network_3 = 0.08* messages + (bandwidht/byte_per_sec_3)+ total; 

        writeln!(file, "{:<15.0} {:<3} {:<15.0} {:<3} {:<10.0} {:<3} {:<10.0} {:<3} {:<10.0} {:<3} {:<10.0} {:<3} {:<10.0} {:<3} {:<10.0} {:<3} {:<10.0}  {:<3} {:<10.0} {:<3}  {:<10.0} {:<3} {:<10.0}", n, " & ", m, " & ",(&band_authorize).mean()/(1000_f64)," & ",(&band_intersect).mean()/(1000_f64)," & ", (&time_judge).mean()*(1000_f64)," & ", (&time_client_auth).mean()*(1000_f64) + (&time_client_inter).mean()*(1000_f64)," & ", (&time_server).mean()*(1000_f64)," & ", network_lan, " & ",network_0," & ", network_1," & ", network_2, " & ", network_3 ).expect("Failed to write header");
        
        // writeln!(file_std, "{:<10} {:<20.3} {:<20.3} {:<15.3} {:<15.3} {:<15.3} {:<15.3} {:<15.3} ", "std dev ", band_authorize.std_dev(),band_intersect.std_dev(), time_judge.std_dev()*(1000_f64),  time_client_auth.std_dev()*(1000_f64), time_client_inter.std_dev()*(1000_f64), time_server.std_dev()*(1000_f64),  time_total.std_dev()*(1000_f64)).expect("Failed to write header");
    }

}


fn main () {
    // // This is the table in the main body of the paper

    // let repetition: usize = 10;

    // println!("We are computing the table in the main body of the paper, so the Verkle tree with an average over {} runs", repetition);
    // let mut input: Vec<Vec<usize>> = Vec::new();
    // for exponent in [10, 16, 20, 24, 26]{         
    //     let size_m = usize::pow(2,exponent);
    //     let size_n = usize::pow(2,10);
    //     input.push(vec![size_n, size_m, 4]);
    //     let size_n = usize::pow(2,16);
    //     input.push(vec![size_n, size_m, 256]);
    //     let size_n = usize::pow(2,20);
    //     input.push(vec![size_n, size_m, 1024]);
    //     let size_n = usize::pow(2,24);
    //     input.push(vec![size_n, size_m, 4096]);
    //     let size_n = usize::pow(2,26);             
	//     input.push(vec![size_n, size_m, 8192]);                     
    // }  
    // papsi_point_table(input.clone(), "results/table_point.txt".to_string(), repetition);

    // This is the table in the appendix 

    let repetition: usize = 2;

    println!("We are computing the table of the appendix, so the Merkle against Verkle tree with an average over {} runs", repetition);
    let mut input: Vec<Vec<usize>> = Vec::new();
    for exponent in [10, 16, 20,24]{
        let size_m = usize::pow(2,exponent);
        let size_n = usize::pow(2,10);
        input.push(vec![size_n, size_m, 4]);
        let size_n = usize::pow(2,16);
        input.push(vec![size_n, size_m, 256]);
        let size_n = usize::pow(2,20);
        input.push(vec![size_n, size_m, 1024]);
        let size_n = usize::pow(2,24);
        input.push(vec![size_n, size_m, 4096]);
    }  
    let mut input_merkle: Vec<Vec<usize>> = Vec::new();           
    for exponent in [10, 16, 20,24]{                         
        let size_m = usize::pow(2,exponent);     
        for exp in [10, 16, 20, 24]{                         
            let size_n = usize::pow(2,exp);          
            input_merkle.push(vec![size_n, size_m]);              
        }
    } 
    papsi_merkle_table(input_merkle, "results/table_merkle.txt".to_string(), repetition);
    papsi_point_table(input.clone(), "results/table_point.txt".to_string(), repetition);
    
    
   }
