# Rastro

Programa para Windows que encontra as sobras de programas que você já desinstalou e as envia para a Lixeira.

[Baixar a versão mais recente](https://github.com/lfazzion/rastro/releases/latest) · [Página do projeto](https://lfazzion.github.io/rastro/)

> O Rastro ainda está em desenvolvimento e pode errar. Revise cada item antes de remover e só esvazie a Lixeira depois de conferir que tudo continua funcionando.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/imagens/sobras-escuro.png">
  <img alt="Lista de sobras encontradas, com tamanho, disco e data de cada uma" src="docs/imagens/sobras-claro.png">
</picture>

## O que ele faz

- **Sobras**: compara as pastas de dados do Windows com os programas instalados e mostra as que parecem não ter mais dono. Também dá para procurar pelo nome de um programa.
- **Desinstalar**: mostra o tamanho de cada programa, anota os arquivos dele assim que você o seleciona, abre o desinstalador oficial e, quando a remoção termina, mostra sozinho o que ficou para trás.
- **Disco**: mapa do espaço usado em qualquer unidade ou pasta, por pasta ou por tipo de arquivo, com a lista dos maiores arquivos. O que você não quer mais vai para a Lixeira dali mesmo; pastas do sistema e de programas instalados ficam protegidas.
- **Histórico**: guarda as análises feitas, com um relatório de cada uma.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/imagens/disco-escuro.png">
  <img alt="Mapa do disco com as pastas e os arquivos no tamanho que ocupam e, ao lado, a lista do maior para o menor" src="docs/imagens/disco-claro.png">
</picture>

## Instalar

1. Baixe `Rastro-windows-x64.zip` na [página de versões](https://github.com/lfazzion/rastro/releases/latest).
2. Extraia o arquivo e abra `Rastro.exe`. Não há instalador e não é preciso ser administrador.

Requer Windows 10 ou 11 de 64 bits e placa de vídeo com OpenGL 2.0 ou mais recente.

O executável não tem assinatura digital, então o Windows pode mostrar o aviso "O Windows protegeu o computador". Para abrir, clique em **Mais informações** e em **Executar assim mesmo**. Se quiser conferir o download antes, compare o resultado deste comando com o arquivo `.sha256` publicado na mesma página:

```powershell
Get-FileHash .\Rastro-windows-x64.zip
```

## Segurança

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/imagens/confirmar-escuro.png">
  <img alt="Confirmação com os itens, o tamanho de cada um e o aviso sobre jogos salvos" src="docs/imagens/confirmar-claro.png">
</picture>

- Nada é apagado de forma definitiva: tudo vai para a Lixeira. Se o Windows não puder usar a Lixeira, como em pastas de rede, a remoção é cancelada.
- Nada é removido sem confirmação, e jogos salvos exigem uma confirmação a mais.
- Antes de remover, o Rastro confere de novo se a pasta mudou, se é um link para outro lugar e se pertence a um programa instalado.
- Pastas do Windows e pastas amplas, como Documentos e AppData, são bloqueadas.
- O Registro é apenas consultado. As chaves encontradas podem ser exportadas para você revisar.
- O programa não usa a internet e não pede permissão de administrador.

A lista é uma estimativa. O selo **Revisar** marca os casos com mais risco de engano: saves, uso recente ou nome parecido com o de algo instalado.

## Onde ficam os dados

Análises, itens ignorados e preferências ficam em `%LOCALAPPDATA%\Rastro`. Para usar o Rastro de modo portátil, crie uma pasta chamada `dados` ao lado do `Rastro.exe`.

Para remover o Rastro, apague o `Rastro.exe` e essa pasta.

## Atalhos

| Tecla | Ação |
| --- | --- |
| `Ctrl+F` | Ir para a busca |
| `F5` | Atualizar |
| `Esc` | Fechar a janela aberta ou o aviso |
| `Backspace` ou `Alt+←` | Voltar à pasta anterior, no Disco |
| `Alt+↑` | Subir uma pasta, no Disco |
| `Tab` e `Espaço` | Navegar e acionar pelo teclado |

## Compilar

É preciso ter o [Rust](https://www.rust-lang.org/tools/install) 1.88 ou mais recente e as ferramentas de C++ do Visual Studio com o SDK do Windows.

```powershell
cargo build --release
```

O resultado fica em `target\release\rastro.exe`. Antes de enviar uma mudança:

```powershell
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

Os testes marcados como `ignored` usam a Lixeira e as pastas reais do computador. Eles não rodam por padrão.

| Arquivo | Responsabilidade |
| --- | --- |
| `src/orphans.rs` | Encontrar pastas sem dono e buscar por nome |
| `src/audit.rs` | Programas instalados, análise antes e depois, relatórios |
| `src/cleanup.rs` | Conferências de segurança e envio à Lixeira |
| `src/sizes.rs` | Tamanho dos programas, medido em segundo plano |
| `src/disk_map.rs` | Leitura do disco em segundo plano e cálculo do mapa |
| `src/ui/` | Interface |

Depois de mudar dependências, rode `scripts\gerar-licencas.ps1`.

## Licença

[MIT](LICENSE). As licenças das bibliotecas incluídas no executável estão em [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).
