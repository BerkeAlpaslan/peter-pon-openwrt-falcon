# Building on a Mac

The build runs on Linux. On a Mac, run the steps of the README's *Build* section in a Linux container of the Mac's own
architecture (arm64 on Apple silicon; Docker Desktop will do). By Stinocon, checked with r709 on an Apple M1 Pro with
Docker Desktop (Debian bookworm arm64, 8 GB): 23 minutes.

Put this `Dockerfile` into the working folder:

```dockerfile
FROM debian:bookworm

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      autoconf automake bison build-essential bzip2 ca-certificates cpio diffstat ecj fastjar file \
      flex gawk gettext git libbz2-dev libelf-dev libgmp-dev liblz4-dev liblzma-dev libmpc-dev \
      libmpfr-dev libncurses-dev libssl-dev libtool libzstd-dev patch pkg-config python3 \
      python3-setuptools quilt rsync squashfs-tools swig time unzip wget xz-utils zlib1g-dev \
 && rm -rf /var/lib/apt/lists/* \
 && ln -sf /bin/bash /bin/sh \
 && useradd -m -u 1000 builder

USER builder
WORKDIR /build
```

Then, on the Mac:

```sh
docker build -t peter-pon-build .
docker volume create peter-pon-build
docker run -dit --name peter-pon -v peter-pon-build:/build peter-pon-build
docker cp FIRMWARE.bin peter-pon:/build/
docker exec -it peter-pon bash
```

In the container, at `/build`, follow the README's steps.

- Use `make -j6` in place of `make -j"$(nproc)"` when Docker Desktop has 8 GB.
- Keep the working folder in the container's volume, not in a folder shared from the Mac: the macOS file system ignores
  case by default, and OpenWrt's build check refuses that.
- Build as an ordinary user. As root, `make` fails in `configure`.
- Copy the image to the Mac with `docker cp peter-pon:/build/openwrt/bin/targets/lantiq/falcon/<image> .`
- After a restart, `docker start -ai peter-pon` opens the container again.
