#!/bin/bash

set -e

./configure;
make;
make install;
radiusd -X;
