FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN dpkg --add-architecture i386 && apt-get update

RUN apt-get install -y \
  wine \
  wine32 \
  wine64 \
  xvfb \
  xauth \
  strace \
  unzip \
  ca-certificates \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /

COPY run.sh /run.sh
RUN chmod +x /run.sh

CMD ["/run.sh"]
