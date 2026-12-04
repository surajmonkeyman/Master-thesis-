
use functions_papsi::*;
use functions_papsi_point::*;
use functions_papsi_merkle::*;

fn papsi_kzg_bandwidth (m: u32, repetition: usize, p: f64){
    let size_m: usize = usize::pow(2,m);
    let input: Vec<Vec<usize>> = vec![vec![1024, size_m, 4], vec![65536, size_m, 16], vec![1048576, size_m, 32]];
    let filename = "results/bandwidth_kzg.txt".to_string();

   papsi_protocol(input, filename, repetition, p);
}

fn papsi_point_bandwidth (m: u32, repetition: usize, p: f64){
    let size_m: usize = usize::pow(2,m);
    let input: Vec<Vec<usize>> = vec![vec![1024, size_m, 4], vec![65536, size_m, 256], vec![1048576, size_m, 1024]];
    let filename = "results/bandwidth_point.txt".to_string();

   papsi_protocol_point(input, filename, repetition, p);
}


fn papsi_merkle_bandwidth (m: u32, repetition: usize, p: f64){
    let size_m: usize = usize::pow(2,m);
    let input: Vec<Vec<usize>> = vec![vec![1024, size_m], vec![65536, size_m], vec![1048576, size_m]];
    let filename = "results/bandwidth_merkle.txt".to_string();

   papsi_protocol_merkle(input, filename, repetition, p);
}


fn main () {
    let repetition: usize = 2;
    let p: f64 = 0.2;
    let m: u32 = 10;
    papsi_kzg_bandwidth(m, repetition, p);
    papsi_point_bandwidth(m, repetition, p);
    papsi_merkle_bandwidth(m, repetition, p);
   }

