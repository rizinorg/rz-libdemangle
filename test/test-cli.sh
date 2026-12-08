#!/bin/sh

# SPDX-FileCopyrightText: 2023 RizinOrg <info@rizin.re>
# SPDX-FileCopyrightText: 2023 deroad <deroad@kumo.xn--q9jyb4c>
# SPDX-License-Identifier: LGPL-3.0-only

CLI="$1"
if [ ! -f "$CLI" ]; then
    echo "$0 <path to demangle cli bin>"
    exit 1
fi

HAS_SWIFT=$("$CLI" | grep "swift")

# terminate on fail (!= 0)
set -e

"$CLI" 'java' 'makeConcatWithConstants(Ljava/lang/String;)Ljava/lang/String;'
"$CLI" -s 'java' 'makeConcatWithConstants(Ljava/lang/String;)Ljava/lang/String;'

"$CLI" 'c++' '@Bar@foo9$wxqv'
"$CLI" -s 'c++' '@Bar@foo9$wxqv'
"$CLI" 'c++' '_ZTTNSt7__cxx1118basic_stringstreamIcSt11char_traitsIcESaIcEEE_ptr'
"$CLI" -s 'c++' '_ZTTNSt7__cxx1118basic_stringstreamIcSt11char_traitsIcESaIcEEE_ptr'

"$CLI" 'rust' 'ZN13test$u20$test4foobE'
"$CLI" -s 'rust' 'ZN13test$u20$test4foobE'

"$CLI" 'msvc' '.?AV?$GHI@$H0VPQR@MNO@JKL@@@DEF@ABC@@'
"$CLI" -s 'msvc' '.?AV?$GHI@$H0VPQR@MNO@JKL@@@DEF@ABC@@'

"$CLI" 'objc' '_i_class1__method2_arg2_'
"$CLI" -s 'objc' '_i_class1__method2_arg2_'

"$CLI" 'pascal' 'OUTPUT_$$_SQUARE$SMALLINT$$SMALLINT'
"$CLI" -s 'pascal' 'OUTPUT_$$_SQUARE$SMALLINT$$SMALLINT'

"$CLI" 'rust' '_RNvC6_123foo3bar'
"$CLI" -s 'rust' '_RNvC6_123foo3bar'

"$CLI" 'd' '_D3std4mainZ'
"$CLI" -s 'd' '_D3std4mainZ'

if [ ! -z "$HAS_SWIFT" ]; then
    "$CLI" 'swift' '__TFC4main8FooClasss3barSS'
    "$CLI" -s 'swift' '__TFC4main8FooClasss3barSS'
fi
