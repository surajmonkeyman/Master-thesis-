
use functions_papsi::*;
use functions_papsi_point::*;
use functions_papsi_merkle::*;


fn papsi_widths_kzg (power_of_2: u32, repetition: usize, p: f64){
    let size_n = usize::pow(2,power_of_2);
    let size_m =  usize::pow(2,10);
    let vec_powers: Vec<u32> = divisors::get_divisors(power_of_2);
    let mut input: Vec<Vec<usize>> = Vec::new();
    // KZG proofs take rather long and thus we implement a cap
    for exponent in vec_powers {
        if power_of_2<= 20 && exponent < 10 {
         input.push(vec![size_n, size_m, usize::pow(2,exponent)]);   
        }
        else if exponent <=6 {
        input.push(vec![size_n, size_m, usize::pow(2,exponent)]);
        }
    }
    if size_n < usize::pow(2,10) {
        input.push(vec![size_n, size_m, size_n]);
    }
    let filename = format!("results/papsi_benchmark_kzg_widths_2_pow_{}_p_{}.txt", power_of_2,p);
   papsi_protocol(input, filename, repetition,p);
}

fn papsi_widths_pointproofs(power_of_2: u32, repetition: usize, p: f64){
    let size_n = usize::pow(2,power_of_2);
    let size_m =  usize::pow(2,10);
    let vec_powers: Vec<u32> = divisors::get_divisors(power_of_2);
    let mut input: Vec<Vec<usize>> = Vec::new();
    for exponent in vec_powers {
        if exponent <= 16 {
         input.push(vec![size_n, size_m, usize::pow(2,exponent)]);   
        }
    }
    if size_n <= 65536 {
        input.push(vec![size_n, size_m, size_n]);
    }
    let filename = format!("results/papsi_benchmark_poins_widths_2_pow_{}_p_{}.txt", power_of_2,p);

    papsi_protocol_point(input, filename, repetition, p);
}

fn main () {

    let repetition = 10;
    for p in [0.1, 0.2, 0.3]{
        for i in [10, 16, 20]{
            println!("kzg 2 to the power {}", i);
            papsi_widths_kzg(i, repetition, p);
        }
        for i in [10, 16, 20, 24, 26]{
            println!("pointproofs 2 to the power {}", i);
            papsi_widths_pointproofs(i, repetition, p);
        }
    }
}

/*
pointproofs p=20:

for n= 2^10 width = 4           for p=30 width = 32
for n= 2^16 width = 256
for n= 2^20 width = 1024
for n= 2^24 width = 4096
for n= 2^26 width = 8192


KZG:
for n= 2^10 width = 4
for n= 2^16 width = 4           for p=30, width = 16
for n= 2^20 width = 16          for p=10, width = 4
for n= 2^24 width = 16
*/