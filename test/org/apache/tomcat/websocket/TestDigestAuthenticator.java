/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.tomcat.websocket;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.buf.HexUtils;

public class TestDigestAuthenticator {

    private static final String USER = "proxy";
    private static final String PWD = "proxy-pass";
    private static final String REALM = "proxy-realm";
    private static final String NONCE = "dcd98b7102dd2f0e8b11d0f600bfb0c093";
    private static final String CHALLENGE = "Digest realm=\"" + REALM + "\", nonce=\"" + NONCE + "\", qop=\"auth\"";

    private static final Pattern PARAMETER = Pattern.compile("(\\w+)\\s*=\\s*(?:\"([^\"]*)\"|([^,\\s]*))");


    @Test
    public void testConnectMethod() throws Exception {
        String authorization =
                new DigestAuthenticator().getAuthorization("CONNECT", "localhost:8080", CHALLENGE, USER, PWD, null);

        Map<String,String> parameters = parse(authorization);
        Assert.assertEquals("localhost:8080", parameters.get("uri"));
        Assert.assertEquals(expectedResponse("CONNECT", parameters), parameters.get("response"));
        Assert.assertNotEquals(expectedResponse("GET", parameters), parameters.get("response"));
    }


    @Test
    public void testGetMethod() throws Exception {
        String authorization =
                new DigestAuthenticator().getAuthorization("GET", "/foo/", CHALLENGE, USER, PWD, null);

        Map<String,String> parameters = parse(authorization);
        Assert.assertEquals("/foo/", parameters.get("uri"));
        Assert.assertEquals(expectedResponse("GET", parameters), parameters.get("response"));
    }


    @Test
    public void testDefaultMethodIsGet() throws Exception {
        String authorization = new DigestAuthenticator().getAuthorization("/foo/", CHALLENGE, USER, PWD, null);

        Map<String,String> parameters = parse(authorization);
        Assert.assertEquals(expectedResponse("GET", parameters), parameters.get("response"));
    }


    @Test
    public void testNoOpaque() throws Exception {
        String authorization =
                new DigestAuthenticator().getAuthorization("GET", "/foo/", CHALLENGE, USER, PWD, null);

        Assert.assertFalse(authorization, authorization.contains("opaque"));
    }


    @Test
    public void testOpaque() throws Exception {
        String authorization = new DigestAuthenticator().getAuthorization("GET", "/foo/",
                CHALLENGE + ", opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"", USER, PWD, null);

        Assert.assertEquals("5ccc069c403ebaf9f0171e9517f40e41", parse(authorization).get("opaque"));
    }


    @Test
    public void testBasicIgnoresMethod() throws Exception {
        String challenge = "Basic realm=\"" + REALM + "\"";
        BasicAuthenticator basicAuthenticator = new BasicAuthenticator();
        Assert.assertEquals(basicAuthenticator.getAuthorization("/foo/", challenge, USER, PWD, null),
                basicAuthenticator.getAuthorization("CONNECT", "localhost:8080", challenge, USER, PWD, null));
    }


    private static Map<String,String> parse(String authorization) {
        Assert.assertTrue(authorization, authorization.startsWith("Digest "));
        Map<String,String> parameters = new HashMap<>();
        Matcher m = PARAMETER.matcher(authorization.substring(7));
        while (m.find()) {
            parameters.put(m.group(1), m.group(2) != null ? m.group(2) : m.group(3));
        }
        return parameters;
    }


    private static String expectedResponse(String method, Map<String,String> parameters) throws Exception {
        String ha1 = md5(USER + ":" + REALM + ":" + PWD);
        String ha2 = md5(method + ":" + parameters.get("uri"));
        return md5(ha1 + ":" + NONCE + ":" + parameters.get("nc") + ":" + parameters.get("cnonce") + ":" +
                parameters.get("qop") + ":" + ha2);
    }


    private static String md5(String value) throws Exception {
        return HexUtils.toHexString(
                MessageDigest.getInstance("MD5").digest(value.getBytes(StandardCharsets.ISO_8859_1)));
    }
}
