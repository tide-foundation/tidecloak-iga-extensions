package org.tidecloak.iga.nginx;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** The vectors shared with ork, asgard and idp. Change them only in lockstep. */
class PrivateHostnameTest {

    static Stream<Arguments> vectors() {
        return Stream.of(
                Arguments.of("myrealm", "oyrwh4bw5lgj7umz3237a5737o22fd725t42zescilu5r7zqhika"),
                Arguments.of("MyRealm", "wwaessvolaytfigdxavvdwgny44cuvwreghmpizf6drxydlznnca"),
                Arguments.of("my_realm", "6vowlhoidzuvt32xycmomogc6ej7e7ri3i5nbxcgwvqvgjsur2da"),
                Arguments.of("a", "zklycewkdo64v6wcggzzui64jwtyn37ycr6e44vzqb3yll7ojc5q"),
                Arguments.of("A".repeat(60), "yx5sgw7p3b23sfp2nrdqfj5lxe6kz46xyqklohf676pbwcu7xvaq"),
                Arguments.of("3f2504e0-4f89-11d3-9a0c-0305e82c3301",
                        "2g726sx7mu6le6mew7mxrzi2pvag2fls36k5ebocks7lddobgtjq"),
                Arguments.of("réalm", "r3wpzsvupff37yjt7kygxetgmnu2mnp5rxzfrg5f6ulnxnev5n6q"));
    }

    @ParameterizedTest
    @MethodSource("vectors")
    void domainSafeRealmNameMatchesSharedVectors(String realmName, String expected) {
        assertEquals(expected, PrivateHostname.domainSafeRealmName(realmName));
    }

    @Test
    void fullExampleMatchesSharedVector() {
        assertEquals("oyrwh4bw5lgj7umz3237a5737o22fd725t42zescilu5r7zqhika.client.login.dauth.me",
                PrivateHostname.of("myrealm", "login.dauth.me"));
    }
}
