#!/bin/bash

set -e

make uninstall
rm -rf /usr/local/etc/raddb/
make clean
make distclean

