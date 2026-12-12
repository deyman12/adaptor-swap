# Adaptor Swap

Adaptor signatures: pre-sign encrypted to an adaptor point, complete by revealing the secret, and extract that secret from the completed signature. The mechanism behind atomic swaps and DLCs.

Standard library only. Offline. No dependencies.

## Install

```bash
pip install git+https://github.com/deyman12/adaptor-swap.git
```

## Usage

```bash
adaptor-swap adaptor-point
adaptor-swap pre-sign "pay bob" --adaptor-point <hex>
adaptor-swap complete <s_pre>
adaptor-swap extract <s_completed> <s_pre>
```

## Notes

- Whoever completes one leg reveals the secret that completes the other. That symmetry is the atomicity.
- Messages are SHA256-hashed before signing.

## License

MIT
