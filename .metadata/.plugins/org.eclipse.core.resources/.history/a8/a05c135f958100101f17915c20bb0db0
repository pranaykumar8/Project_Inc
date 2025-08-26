package com.gadgets.Gadgets.controller;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.gadgets.Gadgets.entity.Role;
import com.gadgets.Gadgets.entity.User;
import com.gadgets.Gadgets.repo.UserRepository;
import com.gadgets.Gadgets.securityy.JwtUtil;
import com.gadgets.Gadgets.service.UserService;

@CrossOrigin(origins = "http://localhost:4200")
@RestController
@RequestMapping("/api/auth")
public class AuthController {
	
	@Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;
    
    @Autowired
    private UserService userService;

    
    @Autowired
    private JwtUtil jwtUtil;
    
    
//    @PostMapping("/signup")
//    public User register(@RequestBody User user) {
//        // encode the password before saving
//        user.setPassword(passwordEncoder.encode(user.getPassword()));
//        return userRepository.save(user);
//    }
    
//    @PostMapping("/signup")
//    public ResponseEntity<?> register(@RequestBody User user) {
//        if (user.getPassword() == null || user.getPassword().isEmpty()) {
//            return ResponseEntity.badRequest().body("Password is required");
//        }
//
//        user.setPassword(passwordEncoder.encode(user.getPassword()));
//        User savedUser = userRepository.save(user);
//        return ResponseEntity.ok(savedUser);
//    }
    
   



//    @PostMapping("/signup")
//    public User register(@RequestBody User user) {
//        user.setPassword(passwordEncoder.encode(user.getPassword()));
//        User savedUser = userRepository.save(user);
//        return userRepository.(savedUser.getId(), savedUser.getEmail(), savedUser.getRole());
//    }

//	private User userRepository(Long id, String email, Role role) {
//		// TODO Auto-generated method stub
//		return null;
//	}
    @PostMapping("/signup")
    public Map<String, Object> register(@RequestBody User user) {
        // encode password before saving
        user.setPassword(passwordEncoder.encode(user.getPassword()));
        User savedUser = userRepository.save(user);

        // generate JWT token
        String token = jwtUtil.generateToken(savedUser.getEmail(), savedUser.getRole().name());

        // return JSON response
        Map<String, Object> response = new HashMap<>();
        response.put("id", savedUser.getId());
        response.put("email", savedUser.getEmail());
        response.put("role", savedUser.getRole());
        response.put("token", token);

        return response;
    }
    
    @PostMapping("/login")
    public Map<String, Object> login(@RequestBody User loginRequest) {
        // 1. Find user by email
        User existingUser = userRepository.findByEmail(loginRequest.getEmail())
                .orElseThrow(() -> new RuntimeException("Invalid email or password"));

        // 2. Check password
        if (!passwordEncoder.matches(loginRequest.getPassword(), existingUser.getPassword())) {
            throw new RuntimeException("Invalid email or password");
        }

        // 3. Generate JWT token
        String token = jwtUtil.generateToken(existingUser.getEmail(), existingUser.getRole().name());

        // 4. Build response
        Map<String, Object> response = new HashMap<>();
        response.put("id", existingUser.getId());
        response.put("email", existingUser.getEmail());
        response.put("role", existingUser.getRole());
        response.put("token", token);

        return response;
    }
    
//    @GetMapping("/all-users")
//    public ResponseEntity<?> getAllUsers(@RequestHeader("Authorization") String token) {
//        String jwt = token.substring(7); // remove "Bearer " prefix
//        String role = jwtUtil.extractRole(jwt);
//
//        if (!"ADMIN".equalsIgnoreCase(role)) {
//            return ResponseEntity.status(HttpStatus.FORBIDDEN)
//                                 .body("Only admin can view all user accounts.");
//        }
//
//        List<User> users = userRepository.findAll();
//        return ResponseEntity.ok(users);
//    }

    @GetMapping("/all-users")
    public ResponseEntity<?> getAllUsers(@RequestHeader("Authorization") String token) {
        String jwt = token.substring(7);
        String role = jwtUtil.extractRole(jwt);

        if (!"ADMIN".equalsIgnoreCase(role)) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                                 .body("Only admin can view all user accounts.");
        }

        List<User> users = userService.getAllUsers();
        return ResponseEntity.ok(users);
    }


}
