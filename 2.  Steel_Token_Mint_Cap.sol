// SPDX-License-Identifier: MIT
// Author SteelDragon 2025

// A secure ERC20 token that initially mints 1 million tokens to the deployer and
// allows the owner to mint additional tokens up to a maximum cap of 3 million tokens.
// It includes reentrancy protection, zero-address validation, pausable functionality,
// and permit support for gasless approvals.

pragma solidity ^0.8.20;

// Import OpenZeppelin contracts
import "@openzeppelin/contracts/token/ERC20/extensions/ERC20Burnable.sol";
import "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/access/Ownable2Step.sol";
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
import "@openzeppelin/contracts/security/Pausable.sol";

/**
 * @title Steel2Token
 * @dev ERC20 token with initial supply of 1 million tokens
 * Additional tokens can be minted by the owner up to a maximum of 3 million tokens
 * Includes burning capability, pausable transfers, permit functionality, and secure ownership transfer
 */
contract Steel2Token is ERC20Burnable, ERC20Permit, Ownable2Step, ReentrancyGuard, Pausable {
    using SafeERC20 for IERC20;
    
    // Total initial supply minted at deployment (1,000,000 tokens with 18 decimals)
    uint256 public constant INITIAL_SUPPLY = 1_000_000 * 10**18;
    
    // Maximum total supply allowed (3,000,000 tokens with 18 decimals)
    uint256 public constant MAX_CAP = 3_000_000 * 10**18;

    // Define the token name and symbol as state variables
    string private constant TOKEN_NAME = "Steel2Token";
    string private constant TOKEN_SYMBOL = "Steel2";
    
    // Minting cooldown period (24 hours in seconds)
    uint256 public constant MINTING_COOLDOWN = 24 hours;
    
    // Timestamp of last minting operation
    uint256 private _lastMintTimestamp;
    
    // Track total minted amount for analytics
    uint256 private _totalMinted;
    
    // Metadata
    string private _website = "https://yourproject.com";
    
    // Events
    event TokensCreated(address indexed creator, uint256 initialSupply);
    event TokensMinted(address indexed to, uint256 amount);
    event WebsiteUpdated(string newWebsite);
    event TokensRescued(address indexed token, address indexed to, uint256 amount);

    // Constructor: Runs once when the contract is deployed
    constructor()
        ERC20(TOKEN_NAME, TOKEN_SYMBOL)
        ERC20Permit(TOKEN_NAME)
        Ownable(msg.sender) // Sets the deployer as the owner
    {
        // Mint the initial supply to the contract deployer
        _mint(msg.sender, INITIAL_SUPPLY);
        
        // Update total minted amount
        _totalMinted = INITIAL_SUPPLY;
        
        // Set initial minting timestamp
        _lastMintTimestamp = block.timestamp;

        // Emit token creation event
        emit TokensCreated(msg.sender, INITIAL_SUPPLY);
    }

    /**
     * @notice Allows owner to mint additional tokens up to MAX_CAP
     * @param to Address to receive the minted tokens
     * @param amount Amount of tokens to mint (in wei)
     */
    function mint(address to, uint256 amount) 
        external 
        nonReentrant 
        onlyOwner 
    {
        _mintTokens(to, amount);
    }

    /**
     * @notice User-friendly minting function that automatically handles decimal conversion
     * @param to Address to receive the minted tokens
     * @param wholeTokens Number of whole tokens to mint (e.g., 1000 for 1000 tokens)
     */
    function mintWholeTokens(address to, uint256 wholeTokens) 
        external 
        nonReentrant 
        onlyOwner 
    {
        // Convert whole tokens to wei representation
        uint256 amountWithDecimals = wholeTokens * 10**18;
        _mintTokens(to, amountWithDecimals);
    }
    
    /**
     * @notice Internal function to handle token minting logic
     * @param to Address to receive the minted tokens
     * @param amount Amount of tokens to mint (in wei)
     */
    function _mintTokens(address to, uint256 amount) internal whenNotPaused {
        // Ensure minting cooldown has passed
        require(block.timestamp >= _lastMintTimestamp + MINTING_COOLDOWN, "Minting cooldown active");
        
        // Validate parameters
        require(to != address(0), "Cannot mint to zero address");
        require(amount > 0, "Amount must be greater than zero");
        
        // Check against maximum cap
        uint256 newTotalSupply = totalSupply() + amount;
        require(newTotalSupply <= MAX_CAP, "Exceeds maximum token cap");
        
        // Update minting timestamp
        _lastMintTimestamp = block.timestamp;
        
        // Update total minted amount
        _totalMinted += amount;
        
        // Mint tokens
        _mint(to, amount);

        // Emit minting event
        emit TokensMinted(to, amount);
    }
    
    /**
     * @notice Returns the remaining amount that can be minted before reaching the cap
     * @return The remaining mintable amount in wei
     */
    function remainingMintableSupply() external view returns (uint256) {
        return MAX_CAP - totalSupply();
    }
    
    /**
     * @notice Returns the total amount of tokens that have been minted
     * @return The total minted amount in wei
     */
    function totalMinted() external view returns (uint256) {
        return _totalMinted;
    }
    
    /**
     * @notice Returns the timestamp when minting will be allowed again
     * @return The timestamp when the cooldown period ends
     */
    function nextMintAllowedAt() external view returns (uint256) {
        uint256 cooldownEnd = _lastMintTimestamp + MINTING_COOLDOWN;
        return block.timestamp >= cooldownEnd ? block.timestamp : cooldownEnd;
    }
    
    /**
     * @notice Pause token transfers and minting
     * @dev Can only be called by the owner
     */
    function pause() external onlyOwner {
        _pause();
    }
    
    /**
     * @notice Unpause token transfers and minting
     * @dev Can only be called by the owner
     */
    function unpause() external onlyOwner {
        _unpause();
    }
    
    /**
     * @notice Returns the website URL of the token
     * @return The website URL as a string
     */
    function website() external view returns (string memory) {
        return _website;
    }
    
    /**
     * @notice Updates the website URL
     * @dev Can only be called by the owner
     * @param newWebsite The new website URL
     */
    function setWebsite(string calldata newWebsite) external onlyOwner {
        _website = newWebsite;
        emit WebsiteUpdated(newWebsite);
    }
    
    /**
     * @notice Allows the owner to rescue any ERC20 tokens accidentally sent to this contract
     * @param tokenAddress The address of the token to rescue
     * @param to The address to send the tokens to
     * @param amount The amount of tokens to rescue
     */
    function rescueERC20(address tokenAddress, address to, uint256 amount) 
        external 
        onlyOwner 
        nonReentrant 
    {
        require(tokenAddress != address(this), "Cannot rescue the token itself");
        require(to != address(0), "Cannot send to zero address");
        
        // Use SafeERC20 for safer token transfers
        IERC20(tokenAddress).safeTransfer(to, amount);
        
        emit TokensRescued(tokenAddress, to, amount);
    }
    
    /**
     * @notice Override _update to enforce pausing logic
     * @dev This is called on all transfers, including mints and burns
     */
    function _update(address from, address to, uint256 amount) 
        internal 
        override(ERC20) 
        whenNotPaused 
    {
        super._update(from, to, amount);
    }
    
    /**
     * @notice Returns information about the token's current state
     * @return currentSupply The current total supply of tokens
     * @return maxSupply The maximum possible supply cap
     * @return remainingSupply The remaining tokens that can be minted
     * @return nextMintTime The timestamp when next minting is allowed
     * @return isPaused Whether the token contract is currently paused
     */
    function getTokenInfo() external view returns (
        uint256 currentSupply,
        uint256 maxSupply,
        uint256 remainingSupply,
        uint256 nextMintTime,
        bool isPaused
    ) {
        uint256 cooldownEnd = _lastMintTimestamp + MINTING_COOLDOWN;
        
        return (
            totalSupply(),
            MAX_CAP,
            MAX_CAP - totalSupply(),
            block.timestamp >= cooldownEnd ? block.timestamp : cooldownEnd,
            paused()
        );
    }
    
    /**
     * @notice Burns tokens from the caller's address
     * @param amount Amount of tokens to burn
     */
    function burn(uint256 amount) public override whenNotPaused {
        super.burn(amount);
    }
    
    /**
     * @notice Burns tokens from a specified address (requires allowance)
     * @param account Address to burn tokens from
     * @param amount Amount of tokens to burn
     */
    function burnFrom(address account, uint256 amount) public override whenNotPaused {
        super.burnFrom(account, amount);
    }
}