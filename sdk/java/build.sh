#!/bin/sh
# Builds the SDK, the conformance driver, the example and the unit tests with javac and jar alone (JDK 17 or later; no
# Maven, no Gradle, no other library), then runs the unit tests.
#
#   sh build.sh          build into build/ and run the unit tests
#   sh build.sh build    only build
#
# What comes out:
#   build/wardfix-sdk.jar      the SDK, for your program
#   build/wardfix-driver.jar   the driver of sdk/conformance/run.py:  java -jar build/wardfix-driver.jar
#   build/wardfix-example.jar  the example:                          java -jar build/wardfix-example.jar sdk-config.json
set -e
cd "$(dirname "$0")"
rm -rf build
mkdir -p build/sdk build/driver build/example build/tests
case "$(uname -s 2>/dev/null)" in MINGW*|MSYS*|CYGWIN*|Windows*) sep=";" ;; *) sep=":" ;; esac
flags="-encoding UTF-8 -Xlint:all -Xlint:-serial -Werror --release 17"

javac $flags -d build/sdk $(find src/main/java -name '*.java')
jar --create --file build/wardfix-sdk.jar -C build/sdk .

# The driver and the tests use the inside of the SDK, so they are in its package and next to its classes.
javac $flags -cp build/sdk -d build/driver $(find driver -name '*.java')
jar --create --file build/wardfix-driver.jar --main-class wardfix.sdk.ConformanceDriver -C build/sdk . -C build/driver .

# The example sees only what every program sees: the public part of the jar.
javac $flags -cp build/wardfix-sdk.jar -d build/example $(find example -name '*.java')
jar --create --file build/wardfix-example.jar --main-class wardfix.example.Example -C build/sdk . -C build/example .

javac $flags -cp "build/sdk${sep}build/driver" -d build/tests $(find test -name '*.java')
[ "$1" = build ] && exit 0
java -cp "build/sdk${sep}build/driver${sep}build/tests" wardfix.sdk.Tests ../conformance/vectors.json
