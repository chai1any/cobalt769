#!/bin/sh
# Build isoyuki/lattice-estimator-rs at 914380675fd91dc7dfcd3485026812ebf9e1d4d3
# with cargo build --release --locked --features cli --bin lattice-estimator.
# Usage: tools/estimate_1033.sh /path/to/target/release/lattice-estimator
set -eu
estimator=${1:?pass the lattice-estimator executable}
# For a uniform scalar input, the deterministic rounding residue in q units
# has variance (q*q-1)/(12*q2*q2). Model its standard deviation by a Gaussian.
ct_sigma=0.6656278444415606
for model in matzov chaloy21; do
    for error in binomial:1 "gaussian:$ct_sigma"; do
        "$estimator" estimate --problem lwe -n 1033 -q 1033 -m 1033 \
            --secret binomial:1 --error "$error" --cost-model "$model" --shape-model gsa
    done
    "$estimator" estimate --problem lwe -n 1024 -q 3329 -m 1024 \
        --secret binomial:2 --error binomial:2 --cost-model "$model" --shape-model gsa
done
