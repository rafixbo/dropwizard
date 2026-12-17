package io.dropwizard.auth;

import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;

import java.security.Principal;

@DenyAll
@Path("/class-denied/")
@Produces(MediaType.TEXT_PLAIN)
public class ClassLevelDenyAllResource {

    @GET
    @Path("no-annotation")
    public String noAnnotation() {
        return "reached";
    }

    @GET
    @Path("auth-parameter")
    public String authParameter(@Auth Principal principal) {
        return "reached";
    }

    @PermitAll
    @GET
    @Path("permit-all")
    public String permitAll(@Auth Principal principal) {
        return "reached";
    }

    @RolesAllowed({"ADMIN"})
    @GET
    @Path("admin")
    public String admin(@Auth Principal principal) {
        return "reached";
    }
}
