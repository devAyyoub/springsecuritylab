package com.example.springsecuritylab.securityconfig;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.ArrayList;
import java.util.Collection;

public class RolesConverter implements Converter<Jwt, Collection<GrantedAuthority>> {

    @Override
    public Collection<GrantedAuthority> convert(Jwt jwt) {
        Object rolesClaim = jwt.getClaim("roles");
        Collection<GrantedAuthority> grantedAuthorities = new ArrayList<>();
        if (rolesClaim == null) {
            return grantedAuthorities;
        }
        if (rolesClaim instanceof String) {
            String rolesStr = ((String) rolesClaim).trim();
            if (!rolesStr.isEmpty()) {
                String[] parts = rolesStr.split(",");
                for (String part : parts) {
                    String role = part.trim();
                    if (!role.isEmpty()) {
                        grantedAuthorities.add(new SimpleGrantedAuthority("ROLE_" + role));
                    }
                }
            }
            return grantedAuthorities;
        }
        if (rolesClaim instanceof Collection) {
            for (Object o : (Collection<?>) rolesClaim) {
                String role = String.valueOf(o).trim();
                if (!role.isEmpty()) {
                    grantedAuthorities.add(new SimpleGrantedAuthority("ROLE_" + role));
                }
            }
        }
        return grantedAuthorities;
    }
}
