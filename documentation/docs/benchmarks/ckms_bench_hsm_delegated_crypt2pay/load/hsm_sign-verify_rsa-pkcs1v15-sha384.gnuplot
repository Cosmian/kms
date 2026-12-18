set terminal svg size 1000,500 enhanced font 'Helvetica,12'
set output 'hsm_sign-verify_rsa-pkcs1v15-sha384.svg'
set title 'Throughput — hsm/sign-verify/rsa-pkcs1v15-sha384'
set grid
set xlabel 'Concurrency'
set ylabel 'Requests/s'
set key top left
plot 'hsm_sign-verify_rsa-pkcs1v15-sha384-current-ttlv-json.dat' using 1:2 with linespoints lw 2 pt 7 title 'ttlv-json'
