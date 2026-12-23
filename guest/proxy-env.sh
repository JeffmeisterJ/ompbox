# omp-sandbox guest proxy environment.
# Installed as /etc/profile.d/omp-sandbox-proxy.sh and mirrored in
# /etc/environment by the image build.
export HTTP_PROXY=http://10.0.2.100:3128
export HTTPS_PROXY=http://10.0.2.100:3128
export http_proxy=http://10.0.2.100:3128
export https_proxy=http://10.0.2.100:3128
export NO_PROXY=localhost,127.0.0.1,10.0.2.100
export no_proxy=localhost,127.0.0.1,10.0.2.100
