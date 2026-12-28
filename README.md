# Rastro

Programa grátis e de código aberto para Windows 10 e 11 que encontra as sobras de programas que você já desinstalou (pastas, arquivos e entradas do Registro) e as envia para a Lixeira. Também mostra o que ocupa espaço no disco, encontra arquivos duplicados e responde a comandos no terminal, em texto ou JSON.

[Baixar a versão mais recente](https://github.com/lfazzion/rastro/releases/latest) · [Página do projeto](https://lfazzion.github.io/rastro/)

> O Rastro ainda está em desenvolvimento e pode errar. Revise cada item antes de remover e só esvazie a Lixeira depois de conferir que tudo continua funcionando.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/imagens/sobras-escuro.png">
  <img alt="Lista de sobras encontradas, com tamanho, disco e data de cada uma" src="docs/imagens/sobras-claro.png">
</picture>

## O que ele faz

- **Sobras**: compara as pastas de dados do Windows com os programas instalados e mostra as que parecem não ter mais dono. Também dá para procurar pelo nome de um programa.
- **Desinstalar**: mostra o tamanho de cada programa, anota os arquivos dele assim que você o seleciona, abre o desinstalador oficial e, quando a remoção termina, mostra sozinho o que ficou para trás.
- **Registro**: encontra entradas que apontam para programas e arquivos que não existem mais e consulta tudo o que um programa deixou no Registro. A limpeza salva um backup antes, que volta com um clique.
- **Disco**: mapa do espaço usado em qualquer unidade ou pasta, por pasta ou por tipo de arquivo, com a lista dos maiores arquivos e dos arquivos duplicados. O que você não quer mais vai para a Lixeira dali mesmo; pastas do sistema e de programas instalados ficam protegidas.
- **Histórico**: guarda as análises feitas, com um relatório de cada uma.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/imagens/registro-escuro.png">
  <img alt="Tela Registro com entradas mortas agrupadas por programa, como inicialização e desinstaladores de programas removidos" src="docs/imagens/registro-claro.png">
</picture>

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

- Por padrão, nada é apagado de forma definitiva: tudo vai para a Lixeira. Se o Windows não puder usar a Lixeira, como em pastas de rede, a remoção é cancelada. A exclusão permanente só existe se você ligá-la nas Configurações, com mais uma confirmação.
- Nada é removido sem confirmação, e jogos salvos exigem uma confirmação a mais.
- Antes de remover, o Rastro confere de novo se a pasta mudou, se é um link para outro lugar e se pertence a um programa instalado.
- Pastas do Windows e pastas amplas, como Documentos e AppData, são bloqueadas.
- O Registro só é alterado quando você limpa uma entrada, e sempre com backup antes, ou quando você pede `instalar-comando`, que só mexe no PATH do seu usuário. As entradas do computador (HKLM) pedem permissão de administrador só nessa hora; o que foi encontrado também pode ser exportado para revisão.
- O programa não usa a internet.

A lista é uma estimativa. O selo **Revisar** marca os casos com mais risco de engano: saves, uso recente ou nome parecido com o de algo instalado.

## Onde ficam os dados

Análises, itens ignorados, preferências, mapas de disco, backups do Registro e planos de remoção ficam em `%LOCALAPPDATA%\Rastro`. Para usar o Rastro de modo portátil, crie uma pasta chamada `dados` ao lado do `Rastro.exe`.

Para remover o Rastro, apague o `Rastro.exe` e essa pasta. Se usou `instalar-comando`, rode antes `Rastro.exe instalar-comando --desfazer`.

## Atalhos

| Tecla | Ação |
| --- | --- |
| `Ctrl+F` | Ir para a busca |
| `F5` | Atualizar |
| `Esc` | Fechar a janela aberta ou o aviso |
| `Backspace` ou `Alt+←` | Voltar à pasta anterior, no Disco |
| `Alt+↑` | Subir uma pasta, no Disco |
| `Tab` e `Espaço` | Navegar e acionar pelo teclado |

## Linha de comando

O mesmo `Rastro.exe` responde a comandos no terminal, em scripts e para agentes. O resumo para agentes, com o contrato do JSON e exemplos, está em [llms.txt](https://lfazzion.github.io/rastro/llms.txt).

| Comando | O que faz |
| --- | --- |
| `Rastro.exe resumo` | Mostra as unidades, os maiores programas e o histórico, em uma resposta |
| `Rastro.exe programas` | Lista os programas instalados, do maior para o menor |
| `Rastro.exe sobras` | Lista as pastas deixadas por programas desinstalados |
| `Rastro.exe caches` | Mostra caches, Lixeira e Downloads, e como limpar cada um |
| `Rastro.exe disco C:\` | Mostra o que ocupa espaço na pasta ou unidade; aceita várias |
| `Rastro.exe disco C:\Projetos --pastas build,target` | Acha as pastas com esses nomes e mostra o tamanho de cada uma |
| `Rastro.exe disco C:\Projetos --mais-antigo-que 180` | Lista os arquivos que não mudaram nesse número de dias |
| `Rastro.exe duplicados` | Lista arquivos iguais, com o conteúdo conferido |
| `Rastro.exe registro` | Lista entradas do Registro de programas ou arquivos que não existem mais |
| `Rastro.exe registro --limpar-hkcu` | Prepara um plano de limpeza das entradas do usuário (HKCU) |
| `Rastro.exe historico` | Lista as remoções registradas e as análises salvas |
| `Rastro.exe analisar PROGRAMA` | Mostra o que um programa instalado tem no disco e no Registro |
| `Rastro.exe desinstalar PROGRAMA` | Salva a análise do programa e abre o desinstalador oficial |
| `Rastro.exe desinstalar PROGRAMA --conferir` | Depois do desinstalador, mostra o que ficou para trás |
| `Rastro.exe remover CAMINHO` | Confere o item e prepara um plano de remoção, sem remover nada |
| `Rastro.exe remover --conteudo PASTA` | O mesmo para o que há dentro da pasta, como a Temp |
| `Rastro.exe remover --confirmar ID` | Confere tudo de novo e envia o plano para a Lixeira |
| `Rastro.exe instalar-comando` | Copia o Rastro para uma pasta no PATH do usuário, para chamar só `rastro`; `--desfazer` volta atrás |

A remoção pela linha de comando segue as mesmas regras da janela e vai sempre para a Lixeira, mesmo com a exclusão permanente ligada. Pastas com saves de jogos só entram no plano com `--incluir-saves`. Um plano vale por 15 minutos e uma vez só, e o que mudou depois dele é recusado. A limpeza do Registro pela linha de comando só alcança as entradas do usuário (HKCU), mostradas no plano, e salva um backup antes; as do computador (HKLM) ficam com a janela. O espaço só é liberado quando a Lixeira é esvaziada. Com a janela aberta, ela tira das listas o que foi removido assim que volta a ficar em foco.

As respostas trazem primeiro os totais e depois os 20 maiores itens (`--limite` muda isso). Com `--json`, a resposta sai em JSON, e toda saída diferente de 0 traz `codigo` e `erro`. Os mapas de disco ficam salvos e são usados pela janela e pela linha de comando: a tela Disco abre com o último mapa e só relê a unidade se ele tiver mais de 30 minutos. `Rastro.exe ajuda` lista todas as opções.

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
| `src/cli/` | Comandos de linha de comando |
| `src/ui/` | Interface |

Depois de mudar dependências, rode `scripts\gerar-licencas.ps1`.

## Licença

[MIT](LICENSE). As licenças das bibliotecas incluídas no executável estão em [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).
