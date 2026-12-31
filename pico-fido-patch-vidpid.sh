#!/bin/bash

#
# This file is part of the Pico FIDO distribution (https://github.com/polhenarejos/pico-fido).
# Copyright (c) 2022 Pol Henarejos.
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, version 3.
#
# This program is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
# General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <http://www.gnu.org/licenses/>.
#

VERSION_MAJOR="4" #Version of Pico CCID Core
VERSION_MINOR="0"

echo "----------------------------"
echo "VID/PID patcher for Pico FIDO"
echo "----------------------------"
echo ""

if [ "$#" -le 0 ]; then
    echo "Usage: $0 VID:PID [input_uf2_file] [output_uf2_file]"
    exit 1
fi

if ! [[ "$1" =~ [0-9a-fA-f]{4}:[0-9a-fA-F]{4} ]]
then
    echo "ERROR: Specify vendor and product ids as VID:PID,"
    echo "       4 hexadecimal characters each, e.g.:"
    echo
    echo $0 CAFE:1234
    echo
    exit 1
fi

UF2_FILE_IF="${2:-pico_fido.uf2}"
UF2_FILE_OF="${3:-$UF2_FILE_IF}"

echo -n "Patching ${UF2_FILE_IF}... "

if [[ ! -f "$UF2_FILE_IF" ]]; then
    echo "ERROR: UF2 file ${UF2_FILE_IF} does not exist"
    exit 1
fi

[ "$UF2_FILE_IF" = "$UF2_FILE_OF" ] || cp -R $UF2_FILE_IF $UF2_FILE_OF

LITTLE_VID_PID="\x${1:2:2}\x${1:0:2}\x${1:7:2}\x${1:5:2}"
ANCHOR="\x$VERSION_MINOR\x$VERSION_MAJOR\x01\x02\x03\x01\x00\x00"

perl -pi -e "s/[\x00-\xff]{4}$ANCHOR/$LITTLE_VID_PID$ANCHOR/" $UF2_FILE_OF

echo "Done!"
echo
echo "Patched file was saved in ${UF2_FILE_OF}"
