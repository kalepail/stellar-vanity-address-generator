use criterion::{black_box, criterion_group, criterion_main, Criterion};
use pprof::criterion::{Output, PProfProfiler};
use std::thread;
use stellar_vanity::vanity_key::{check_public_key_literal_bytes, find_parallel};

fn test_generator_postfix_multicore(pattern: &str, threads_count: usize) {
    let postfix = pattern.to_uppercase().into_bytes();
    let _ = find_parallel(threads_count, |key| {
        check_public_key_literal_bytes(key, None, Some(&postfix))
    });
}

fn test_generator_prefix_multicore(pattern: &str, threads_count: usize) {
    let prefix = pattern.to_uppercase().into_bytes();
    let _ = find_parallel(threads_count, |key| {
        check_public_key_literal_bytes(key, Some(&prefix), None)
    });
}

fn criterion_benchmark(c: &mut Criterion) {
    let mut group = c.benchmark_group("postfix");
    // use as many threads as possible
    let num_threads = thread::available_parallelism()
        .map(|parallelism| parallelism.get().saturating_sub(1).max(1))
        .unwrap_or(1);

    println!("Running benchmarks with {} threads", num_threads);

    group
        .bench_function("one", |b| {
            b.iter(|| test_generator_postfix_multicore(black_box("a"), black_box(num_threads)))
        })
        .sample_size(100);

    group
        .bench_function("two", |b| {
            b.iter(|| test_generator_postfix_multicore(black_box("ab"), black_box(num_threads)))
        })
        .sample_size(25);

    group
        .bench_function("three", |b| {
            b.iter(|| test_generator_postfix_multicore(black_box("abc"), black_box(num_threads)))
        })
        .sample_size(10);

    group.finish();

    let mut group = c.benchmark_group("prefix");

    group
        .bench_function("one", |b| {
            b.iter(|| test_generator_prefix_multicore(black_box("a"), black_box(num_threads)))
        })
        .sample_size(100);

    group
        .bench_function("two", |b| {
            b.iter(|| test_generator_prefix_multicore(black_box("ab"), black_box(num_threads)))
        })
        .sample_size(25);

    group
        .bench_function("three", |b| {
            b.iter(|| test_generator_prefix_multicore(black_box("abc"), black_box(num_threads)))
        })
        .sample_size(10);
}

criterion_group! {
    name = benches;
    config = Criterion::default().with_profiler(PProfProfiler::new(1000, Output::Flamegraph(None)));
    targets = criterion_benchmark
}
criterion_main!(benches);
