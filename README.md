## Blockchain Genetic Data Protection

GeneLock is a decentralized smart contract system for controlling and protecting access to genomic data on the blockchain. It provides individuals with complete sovereignty over their genetic information while enabling secure, auditable access management.

## Overview

GeneLock allows individuals to:
- Register and store encrypted genetic data references on-chain
- Grant granular access permissions to researchers, medical professionals, or institutions
- Revoke access at any time
- Track all access attempts and usage history
- Set time-limited access windows
- Receive compensation for data sharing (optional)

## Features

- **Data Ownership**: Complete control over who can access your genetic data
- **Access Control Lists**: Fine-grained permissions management
- **Audit Trail**: Immutable record of all access requests and grants
- **Time-Based Permissions**: Set expiration dates for access rights
- **Access Logging**: Track when and by whom data was accessed
- **Compensation Tracking**: Optional payment requirements for data access
- **Emergency Access**: Special provisions for medical emergencies
- **Data Deletion Requests**: Request removal of data references

## Smart Contract Functions

### Data Management
- `register-genetic-data`: Register new genetic data reference
- `update-data-hash`: Update encrypted data reference
- `request-data-deletion`: Mark data for deletion
- `get-data-info`: Retrieve data information

### Access Control
- `grant-access`: Grant access to specific entity
- `revoke-access`: Revoke previously granted access
- `request-access`: Request access to genetic data
- `check-access`: Verify access permissions
- `extend-access`: Extend expiration date for existing access

### Audit & Tracking
- `log-data-access`: Record data access event
- `get-access-logs`: Retrieve access history
- `get-access-request`: View specific access request

### Administration
- `set-emergency-access`: Enable emergency medical access
- `update-consent-status`: Update consent preferences

## Getting Started

### Prerequisites
- Clarinet CLI installed
- Node.js and npm

### Installation

```bash
cd genelock
npm install
```

### Check Contracts

```bash
clarinet check
```

### Run Tests

```bash
clarinet test
```

## Usage Example

1. **Register Genetic Data**
```clarity
(register-genetic-data 
  "QmX...encrypted-hash" 
  "Whole Genome Sequence"
  u1000000)
```

2. **Grant Access**
```clarity
(grant-access 
  u1 
  'SP2J6ZY48GV1EZ5V2V5RB9MP66SW86PYKKNRV9EJ7 
  u52595 
  (some u500000))
```

3. **Check Access**
```clarity
(check-access u1 'SP2J6ZY48GV1EZ5V2V5RB9MP66SW86PYKKNRV9EJ7)
```

## Security Considerations

- Genetic data itself is NOT stored on-chain, only encrypted references
- Access control is enforced at the smart contract level
- All access attempts are logged immutably
- Data owners can revoke access at any time
- Emergency access provisions include safeguards and logging

## License

MIT

## Contributing

Contributions are welcome! Please ensure all contracts pass `clarinet check` before submitting PRs.
